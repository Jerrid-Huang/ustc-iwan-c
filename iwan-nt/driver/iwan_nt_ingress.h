#ifndef IWAN_NT_INGRESS_H
#define IWAN_NT_INGRESS_H

/*
 * iWAN NT receive pipeline.
 *
 * One outer UDP payload goes in; either an inner IP packet comes out through
 * the data sink, or a control frame is queued for the PASSIVE consumer, or the
 * payload is dropped with a counter that says why.
 *
 * This module has no kernel dependency: it is plain C over byte buffers plus
 * the two kernel-free modules it drives (demux and the control ring). It
 * performs no allocation and never blocks, so it can run inside the WSK
 * receive callback at IRQL <= DISPATCH_LEVEL.
 *
 * Serialization: every call must be serialized by the caller. The ring is
 * single-producer, and the counters have one writer per counter, so two
 * concurrent callbacks would break both. The WSK path holds the datagram
 * receive lock across the call, which also keeps the frame transform
 * single-threaded as required.
 *
 * Buffer ownership: Payload is transformed in place when the session is
 * encrypted, so the caller must hand over a writable, contiguous copy of the
 * UDP payload and must not reuse or free it until this call returns. The inner
 * packet handed to the data sink points into that same buffer, so the sink
 * must either consume it synchronously or copy it out; it may not retain the
 * pointer.
 */

#include "iwan_nt_types.h"

#include "iwan_nt_demux.h"
#include "iwan_nt_frame.h"
#include "iwan_nt_ring.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Highest route the session table can key, plus one. It mirrors
 * IWAN_NT_CREDENTIALS_ROUTE_MAX in iwan_nt_ioctl.h, the ABI the control path
 * reads the route from; a _Static_assert in iwan_nt_control.c keeps the two
 * equal so a value that passes the control path is always addressable here.
 */
#define IWAN_NT_INGRESS_ROUTE_MAX 8u

/*
 * One session, keyed by (RouteIndex, Sid).
 *
 * The sid alone is not the key: two routes of one aggregation group may hold
 * sessions that were handed the same sid, and a received frame may only ever be
 * validated against the session of the route it arrived on. RouteIndex 0 is the
 * only route of a profile that does not aggregate, so a zero-filled entry is
 * today's single-route session.
 */
typedef struct _IWAN_NT_INGRESS_SESSION {
    /* Route slot this session belongs to; 0 is the single-route default. */
    uint32_t RouteIndex;
    uint16_t Sid;
    uint32_t Token;
    /* Nonzero when the session negotiated an XOR-transformed DATA body. */
    int Encrypted;
    /* XOR key; read only when Encrypted is nonzero. */
    uint8_t Key[IWAN_NT_FRAME_KEY_LEN];
} IWAN_NT_INGRESS_SESSION;

/* One slot of the receive session table. */
typedef struct _IWAN_NT_INGRESS_ROUTE {
    IWAN_NT_INGRESS_SESSION Session;
    /* Nonzero when SetSession installed this slot. */
    int Valid;
} IWAN_NT_INGRESS_ROUTE;

typedef enum _IWAN_NT_INGRESS_RESULT {
    /* The inner packet was passed to the data sink. */
    IwanNtIngressDelivered = 0,
    /*
     * A control frame was queued on the control ring. The ring holds the
     * complete received frame, header and signature included, so the PASSIVE
     * consumer can run the demux again to recover the type and session fields
     * instead of trusting a second, divergent parser.
     */
    IwanNtIngressQueuedControl,
    /*
     * No session is installed for the route the payload arrived on; nothing may
     * be accepted on that route. This also covers a route that has no session
     * while another route does: a frame must never be judged by another route's
     * session, which is what keeps two routes from claiming each other's
     * frames.
     */
    IwanNtIngressDroppedNoSession,
    /* demux rejected the payload: short, wrong sid/token, bad signature, etc. */
    IwanNtIngressDroppedMalformed,
    /* The DATA frame decoded but the inner packet failed validation. */
    IwanNtIngressDroppedBadInner,
    /* A control frame arrived but the ring is full. */
    IwanNtIngressDroppedControlFull,
    /* The control ring is too small to ever hold a frame this long. */
    IwanNtIngressDroppedControlTooLarge,
    /* A control frame arrived and no control ring is configured. */
    IwanNtIngressDroppedControlNoRing,
    /* The inner packet decoded but no data sink is configured. */
    IwanNtIngressDroppedNoSink,
    /* SEGRT payload: recognized, deliberately not handled at this stage. */
    IwanNtIngressDroppedSegrt,
    /* A type with no known framing rule. */
    IwanNtIngressDroppedUnknown,
    /* Bad arguments, or the counters found the module misused. */
    IwanNtIngressBadArgument
} IWAN_NT_INGRESS_RESULT;

/*
 * Hand one decoded inner packet to the adapter for indication.
 *
 * IRQL: <= DISPATCH_LEVEL, same as the caller.
 * Ownership: Inner points into the caller's payload buffer and is only valid
 * during the call. The sink must not block, must not retain the pointer and
 * must not call back into the ingress.
 */
typedef void (*IWAN_NT_INGRESS_DATA_SINK)(
    _In_opt_ void *Context,
    _In_reads_bytes_(Length) const uint8_t *Inner,
    _In_ size_t Length,
    _In_ unsigned Family,
    _In_opt_ void *View
    );

/*
 * Observe one decoded inner packet before it is delivered or rejected.
 *
 * The aggregate scheduler uses it to credit the ACK of the reverse flow; it
 * runs on the receive path, so it must not block, must not retain the pointer
 * and must not call back into the ingress. RouteIndex is the route the frame
 * arrived on, not the route the packet's flow is pinned to.
 */
typedef void (*IWAN_NT_INGRESS_DATA_NOTE)(
    _In_opt_ void *Context,
    _In_reads_bytes_(Length) const uint8_t *Inner,
    _In_ size_t Length,
    _In_ unsigned Family,
    _In_ uint32_t RouteIndex
    );

typedef struct _IWAN_NT_INGRESS_COUNTERS {
    uint64_t Receives;          /* every call that had a payload */
    uint64_t Delivered;         /* inner packets handed to the sink */
    uint64_t BytesDelivered;    /* inner bytes handed to the sink */
    uint64_t QueuedControl;     /* control frames put on the ring */
    uint64_t DroppedNoSession;
    uint64_t DroppedMalformed;
    uint64_t DroppedBadInner;
    uint64_t DroppedControlFull;
    uint64_t DroppedControlTooLarge;
    uint64_t DroppedControlNoRing;
    uint64_t DroppedNoSink;
    uint64_t DroppedSegrt;
    uint64_t DroppedUnknown;
} IWAN_NT_INGRESS_COUNTERS;

typedef struct _IWAN_NT_INGRESS {
    /* Optional: when NULL, control frames are dropped and counted. */
    PIWAN_NT_RING ControlRing;
    /*
     * Session table keyed by route index. The transport that carries more than
     * one route lands later; until then every install and every receive names
     * slot 0, which is exactly the single-session behaviour this module had.
     */
    IWAN_NT_INGRESS_ROUTE Routes[IWAN_NT_INGRESS_ROUTE_MAX];
    IWAN_NT_INGRESS_DATA_SINK DataSink;
    void *DataSinkContext;
    /* Optional observer that runs before the sink and before every reject. */
    IWAN_NT_INGRESS_DATA_NOTE DataNote;
    void *DataNoteContext;
    /*
     * Opaque caller token handed back to the sink unchanged. The kernel receive
     * path uses it to tell the sink where the frame came from, so the sink can
     * point NDIS at the provider's buffer instead of a copy; nothing in this
     * module looks at it. Only IwanNtIngressReceiveWithView sets it.
     */
    void *View;
    IWAN_NT_INGRESS_COUNTERS Counters;
} IWAN_NT_INGRESS, *PIWAN_NT_INGRESS;

/*
 * Zero the module: the session table, the counters and both attachments.
 *
 * IRQL: PASSIVE_LEVEL.
 * Ownership: Ingress is caller-owned and must outlive every Receive.
 */
void IwanNtIngressInitialize(
    _Out_ PIWAN_NT_INGRESS Ingress
    );

/*
 * Install or replace the session of the route named by Session->RouteIndex.
 *
 * RouteIndex 0 is the only route of a profile that does not aggregate, so a
 * caller from before the route key existed (zero-filled Session) installs
 * exactly the session it installed before. An index at or past
 * IWAN_NT_INGRESS_ROUTE_MAX is ignored: the control path refuses such a value
 * before it reaches the driver, and there is no slot to key it to here.
 *
 * IRQL: PASSIVE_LEVEL, and no Receive may be running concurrently.
 * Ownership: the values are copied, so the caller keeps ownership of Session.
 */
void IwanNtIngressSetSession(
    _Inout_ PIWAN_NT_INGRESS Ingress,
    _In_ const IWAN_NT_INGRESS_SESSION *Session
    );

/*
 * Remove the session of one route, leaving every other route's session in
 * place. Same IRQL and serialization rules as IwanNtIngressClearSession.
 */
void IwanNtIngressClearSessionAt(
    _Inout_ PIWAN_NT_INGRESS Ingress,
    _In_ uint32_t RouteIndex
    );

/*
 * Remove every session and wipe every stored key, so any further payload is
 * dropped and counted. Used by the stop path; it does not touch the ring or the
 * sink.
 *
 * IRQL: PASSIVE_LEVEL, and no Receive may be running concurrently.
 */
void IwanNtIngressClearSession(
    _Inout_ PIWAN_NT_INGRESS Ingress
    );

/*
 * Copy the session installed for one route out, and report whether the route
 * has one. Returns 0 and leaves Session untouched when it does not.
 *
 * IRQL: <= DISPATCH_LEVEL; the caller serializes against the writers exactly as
 * it does before a Receive call.
 */
int IwanNtIngressGetSession(
    _In_ const IWAN_NT_INGRESS *Ingress,
    _In_ uint32_t RouteIndex,
    _Out_ IWAN_NT_INGRESS_SESSION *Session
    );

/*
 * Nonzero when at least one route has a session. This is the single bit the
 * stats and link-state paths report; with one route it is exactly the old
 * SessionValid flag.
 *
 * IRQL: <= DISPATCH_LEVEL.
 */
int IwanNtIngressAnySession(
    _In_ const IWAN_NT_INGRESS *Ingress
    );

/*
 * Attach the control ring and the data sink.
 *
 * IRQL: PASSIVE_LEVEL, and no Receive may be running concurrently.
 * Ownership: neither object is freed here; both must outlive the attachment.
 */
void IwanNtIngressAttach(
    _Inout_ PIWAN_NT_INGRESS Ingress,
    _In_opt_ PIWAN_NT_RING ControlRing,
    _In_opt_ IWAN_NT_INGRESS_DATA_SINK DataSink,
    _In_opt_ void *DataSinkContext
    );

/*
 * Attach the pre-delivery observer (NULL removes it).
 *
 * IRQL: PASSIVE_LEVEL, and no Receive may be running concurrently.
 */
void IwanNtIngressSetDataNote(
    _Inout_ PIWAN_NT_INGRESS Ingress,
    _In_opt_ IWAN_NT_INGRESS_DATA_NOTE DataNote,
    _In_opt_ void *DataNoteContext
    );

/*
 * Process one received UDP payload that arrived on RouteIndex.
 *
 * IRQL: <= DISPATCH_LEVEL.
 * Ownership: Payload is writable and owned by the caller for the duration of
 * the call; it may be transformed in place. Length must be at least
 * IWAN_NT_FRAME_HDR_LEN and is the exact UDP payload length.
 *
 * The frame is validated against the session of the route it arrived on: a
 * route with no session drops it as IwanNtIngressDroppedNoSession, and a route
 * with a different session classifies it through that session's sid and token
 * (so a frame belonging to another route is refused as malformed). Handshake
 * answers are queued on the ring even when the route has no session yet,
 * because that answer is what creates it.
 *
 * Returns the outcome; the counters are updated for every outcome. Every
 * returned value other than IwanNtIngressDelivered and
 * IwanNtIngressQueuedControl means the payload left no trace other than a
 * counter.
 */
IWAN_NT_INGRESS_RESULT
IwanNtIngressReceiveRoute(
    _Inout_ PIWAN_NT_INGRESS Ingress,
    _In_ uint32_t RouteIndex,
    _Inout_updates_bytes_(Length) uint8_t *Payload,
    _In_ size_t Length
    );

/* Same, for route 0: the single route of a profile that never aggregates. */
IWAN_NT_INGRESS_RESULT
IwanNtIngressReceive(
    _Inout_ PIWAN_NT_INGRESS Ingress,
    _Inout_updates_bytes_(Length) uint8_t *Payload,
    _In_ size_t Length
    );

/*
 * Same as IwanNtIngressReceiveRoute, but hands View to the data sink.
 *
 * View is opaque here and is not interpreted; it only has to stay valid for the
 * duration of the call, exactly like Payload. Passing NULL is the same as
 * calling IwanNtIngressReceiveRoute.
 *
 * IRQL: <= DISPATCH_LEVEL. Calls must be serialized.
 */
IWAN_NT_INGRESS_RESULT
IwanNtIngressReceiveWithView(
    _Inout_ PIWAN_NT_INGRESS Ingress,
    _In_ uint32_t RouteIndex,
    _Inout_updates_bytes_(Length) uint8_t *Payload,
    _In_ size_t Length,
    _In_opt_ void *View
    );

/*
 * Copy the counters out.
 *
 * IRQL: <= DISPATCH_LEVEL.
 * This is an advisory snapshot: a concurrent Receive can advance the counters
 * while the copy runs, so a reader must treat it as approximate. Aligned
 * 64-bit loads are indivisible on the supported targets, so no value is torn,
 * only mutually inconsistent by one update.
 */
void IwanNtIngressGetCounters(
    _In_ const IWAN_NT_INGRESS *Ingress,
    _Out_ IWAN_NT_INGRESS_COUNTERS *Counters
    );

#ifdef __cplusplus
}
#endif

#endif
