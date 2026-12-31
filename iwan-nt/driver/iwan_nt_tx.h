#ifndef IWAN_NT_TX_H
#define IWAN_NT_TX_H

#include "iwan_nt_types.h"
#include "iwan_nt_addr.h"

#include "iwan_nt_frame.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Outbound slot pool with a deferred submit queue.
 *
 * The send path must not allocate on the transmit path: an NDIS send can arrive
 * at DISPATCH_LEVEL, where neither IRPs nor MDLs may be created. Every slot is
 * therefore built once at PASSIVE_LEVEL and recycled by the IRP completion
 * routine, which runs at DISPATCH_LEVEL.
 *
 * The pool also decides *when* to talk to the socket. One WskSendMessages call
 * costs far more than copying a packet, and the stack hands the miniport one
 * NBL per call, so submitting inside the NDIS send call means one provider call
 * per packet. Instead, every staged packet joins a pending chain which a system
 * send path submits whole batches itself (no thread wake per packet), and the
 * miniport completes the NBL as soon as the bytes have been copied into a slot. Measured on the test link: batch size 1
 * gave ~15 kpps, and the cost was per-submit, not per-byte (64 B and 1400 B
 * payloads reached the same packet rate).
 *
 * One slot per staged datagram. The pool is the two-level queue in one array: the
 * drain thread keeps up to IWAN_NT_TX_MAX_CHAIN slots in flight, the rest stay
 * on the pending list and are submitted by the next round, so a burst is absorbed
 * instead of rejected. Only when every slot is busy does a send fail, and then it
 * fails as NDIS_STATUS_RESOURCES rather than growing kernel memory without bound.
 */
#define IWAN_NT_TX_SLOTS 256UL
#define IWAN_NT_TX_BUFFER_BYTES 2048UL

/*
 * Largest number of frames handed to the provider in one call. WireGuardNT uses
 * 256 per round (PEER_XMIT_PACKETS_PER_ROUND); 32 was the value every earlier
 * measurement ran with, so raising it is an A/B: the drain loop takes as much as
 * this and the pending chain allows, and the provider accepts the whole chain in
 * one call.
 */
#define IWAN_NT_TX_MAX_CHAIN 128UL

/*
 * How long the drain thread waits before looking for stranded slots. It is a
 * safety net only: the send path submits inline, so under load this thread
 * finds nothing and the wake never costs a packet.
 */
#define IWAN_NT_TX_DRAIN_INTERVAL_MS 1UL

/*
 * Batches per provider call. One call costs ~11-16us on this path while staging
 * costs ~1.7us, so a call per frame is most of the per-packet budget; every
 * queue of FRAMES_PER_CALL frames drains up to IWAN_NT_TX_MAX_CHAIN in one
 * call. The 1 ms drain thread is the safety net for a lone packet.
 */
#define IWAN_NT_TX_FRAMES_PER_CALL 32UL

/* A flush this short is latency sensitive (acknowledgements), drain at once. */
#define IWAN_NT_TX_IMMEDIATE_FRAMES 4UL

/*
 * Second level of the queue: whole sealed frames kept in flat memory when no
 * slot is free. Slots cost an MDL and an IRP each, so they stay the in-flight
 * window (256); the overflow goes here as plain bytes and the drain thread
 * moves them into slots as the provider completes. Without this level a burst
 * that outran the in-flight window was dropped inside the stack with no
 * counter moving at all (measured 2026-11-17: in-flight pegged at 256 while
 * "rejected" stayed 0 and one third of the generator's packets never arrived).
 *
 * WireGuardNT keeps 1024 queued packets per peer (MAX_QUEUED_PACKETS); this is
 * the same order of magnitude, sized to hold ~10 ms of a saturated link.
 */
#define IWAN_NT_TX_QUEUE_MAX 1024UL
#define IWAN_NT_TX_QUEUE_BYTES 2048UL

typedef struct _IWAN_NT_TX IWAN_NT_TX, *PIWAN_NT_TX;

typedef struct _IWAN_NT_TX_SLOT {
    struct _IWAN_NT_TX *Owner;
    PVOID Buffer;
    PMDL Mdl;
    PIRP Irp;
    WSK_BUF_LIST List;
    ULONG Index;
    /*
     * Transport route this frame belongs to. The pool treats it as an opaque
     * tag: it only has to hand the same value back to the submit callback, so
     * frames of one route are never batched into another route's provider
     * call. The transport, not the pool, owns the meaning and the range.
     */
    uint32_t RouteIndex;
    BOOLEAN InUse;
    /* Set while the slot hangs on the pending chain, waiting for the drain. */
    BOOLEAN Staged;
} IWAN_NT_TX_SLOT, *PIWAN_NT_TX_SLOT;

/*
 * Submit one or more datagrams. Implemented by the socket layer; the pool only
 * decides when to call it. A single IRP covers the whole chain, so the slot
 * that owns the IRP releases every slot in the batch when it completes.
 */
typedef NTSTATUS (*IWAN_NT_TX_SUBMIT)(
    _In_opt_ void *Context,
    _In_ uint32_t RouteIndex,
    _In_ PWSK_BUF_LIST List,
    _In_ ULONG Messages,
    _In_ PIRP Irp
    );

/*
 * One inner packet of a batch. The header and key are shared by the batch,
 * because a batch belongs to a single session and a single frame type.
 */
typedef struct _IWAN_NT_TX_SLOT IWAN_NT_TX_SLOT, *PIWAN_NT_TX_SLOT;

typedef struct _IWAN_NT_TX_ITEM {
    const uint8_t *Inner;
    size_t InnerLength;

    /*
     * Slot the caller already filled: Inner then points at Slot->Buffer plus
     * the frame header, so the frame is sealed in place and nothing is copied
     * again. NULL means the batch has to claim a slot and copy the payload.
     */
    PIWAN_NT_TX_SLOT Slot;

    /*
     * Set instead of Slot when no slot could be claimed: a frame buffer from
     * the second-level queue, already holding the inner packet at
     * IWAN_NT_FRAME_HDR_LEN. Exactly one of Slot and Queued is non-NULL for a
     * staged packet; both NULL means the payload is still in caller memory.
     */
    PUCHAR Queued;
} IWAN_NT_TX_ITEM, *PIWAN_NT_TX_ITEM;

typedef struct _IWAN_NT_TX_QUEUE_FRAME {
    PUCHAR Buffer;
    ULONG Length;
    /* Route the sealed frame is waiting to be submitted on. */
    uint32_t RouteIndex;
} IWAN_NT_TX_QUEUE_FRAME;

struct _IWAN_NT_TX {
    KSPIN_LOCK Lock;
    KEVENT IdleEvent;
    IWAN_NT_TX_SUBMIT Submit;
    void *SubmitContext;
    ULONG SlotCount;
    /*
     * One batch is one submit, which is one WskSendMessages call. Accepted/this
     * is the average number of frames handed to the socket at once, which is the
     * number to watch when per-frame cost dominates.
     */
    ULONG Batches;
    ULONG FreeCount;
    ULONG InFlight;
    /* Counters are updated under Lock, so they stay exact. */
    ULONG64 Submitted;
    ULONG64 Completed;
    ULONG64 SubmitErrors;
    ULONG64 NoSlot;
    ULONG64 TooLarge;
    /* Largest chain the drain thread ever built; proves batching is working. */
    ULONG64 MaxBatch;
    /* Counts staged batches so every N-th one pays for a provider call. */
    /*
     * Time spent per packet, in 100 ns units, accumulated over the whole run:
     * CostSeal covers copy+header+XOR and the list splice, CostSubmit covers the
     * provider call itself. Reported so the next optimization is chosen from
     * numbers instead of guesswork (see module comment).
     */
    ULONG64 CostSeal;
    ULONG64 CostSubmit;
    ULONG64 CostCount;
    /* Wall time the caller spent inside its send entry, 100 ns units. */
    ULONG64 CostEnter;
    ULONG64 CostEnterCount;
    /* Time waited for the pool lock, 100 ns units, and how many claims. */
    ULONG64 CostLock;
    ULONG64 CostLockCount;
    IWAN_NT_TX_SLOT Slots[IWAN_NT_TX_SLOTS];

    /*
     * Second-level queue: claimed frame buffers and the ring of frames that
     * are sealed but have no slot yet. FreeStack makes claim/release O(1);
     * the ring keeps submission order.
     */
    PUCHAR QueueStorage;
    ULONG QueueCapacity;
    PULONG FreeStack;
    ULONG FreeTop;
    IWAN_NT_TX_QUEUE_FRAME Ring[IWAN_NT_TX_QUEUE_MAX];
    ULONG RingHead;
    ULONG RingTail;
    ULONG RingCount;
    ULONG64 QueueDrops;
    /* Deferred submit queue: filled slots waiting for the drain thread. */
    PIWAN_NT_TX_SLOT PendingHead;
    PIWAN_NT_TX_SLOT PendingTail;
    ULONG PendingCount;
    KEVENT DrainEvent;
    PVOID DrainThread;
    BOOLEAN DrainStop;
    BOOLEAN DrainRunning;
};

/*
 * Build the slot pool and start the drain thread.
 *
 * IRQL: PASSIVE_LEVEL.
 * Ownership: Tx is caller-owned and must outlive every send.
 */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTxInitialize(
    _Out_ PIWAN_NT_TX Tx,
    _In_ IWAN_NT_TX_SUBMIT Submit,
    _In_opt_ void *SubmitContext
    );

/*
 * Release the pool. Stops and waits for the drain thread, then flushes what is
 * still pending, and finally requires that nothing is in flight: a completion
 * routine touch of a freed slot cannot be recovered from.
 *
 * IRQL: PASSIVE_LEVEL.
 */
_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTxFinalize(
    _Inout_ PIWAN_NT_TX Tx
    );

/*
 * Transform one inner packet and submit it as one outer datagram, without
 * batching.
 *
 * IRQL: <= DISPATCH_LEVEL.
 * Ownership: Inner is read only and may be released when this returns; the
 * payload is copied into the slot before the submit.
 *
 * Returns STATUS_SUCCESS when the datagram was accepted by the provider, a
 * pending status when it was submitted and will complete later (counted as
 * accepted), STATUS_INSUFFICIENT_RESOURCES when every slot is busy, and
 * STATUS_INVALID_PARAMETER when the inner packet does not fit.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
IwanNtTxSend(
    _Inout_ PIWAN_NT_TX Tx,
    _In_ uint32_t RouteIndex,
    _In_ const IWAN_NT_FRAME_HEADER *Header,
    _In_reads_bytes_opt_(IWAN_NT_FRAME_KEY_LEN) const uint8_t *Key,
    _In_reads_bytes_(InnerLength) const uint8_t *Inner,
    _In_ size_t InnerLength
    );

/*
 * Stage up to Count inner packets for the next batched submit.
 *
 * IRQL: <= DISPATCH_LEVEL.
 * Ownership: Inner is copied before this returns, so the caller may release
 * the packet immediately, even though the submit happens later.
 *
 * Returns the number of packets staged (0..Count) through Accepted, and a
 * status that is an error only when nothing was staged. A short batch is
 * backpressure: the caller keeps the remainder and reports it as resources.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
IwanNtTxSendBatch(
    _Inout_ PIWAN_NT_TX Tx,
    _In_ uint32_t RouteIndex,
    _In_ const IWAN_NT_FRAME_HEADER *Header,
    _In_reads_bytes_opt_(IWAN_NT_FRAME_KEY_LEN) const uint8_t *Key,
    _In_reads_(Count) const IWAN_NT_TX_ITEM *Items,
    _In_ ULONG Count,
    _Out_ PULONG Accepted
    );

/*
 * Submit one already-assembled datagram payload verbatim, without batching.
 *
 * IRQL: <= DISPATCH_LEVEL.
 * Used by the control plane: OPEN, OPEN_ACK, ECHO and CLOSE frames are built
 * in user mode (header, signature and TLVs included), so this path performs
 * no transform at all and must not wait for the drain thread.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
IwanNtTxSendRaw(
    _Inout_ PIWAN_NT_TX Tx,
    _In_ uint32_t RouteIndex,
    _In_reads_bytes_(Length) const uint8_t *Payload,
    _In_ size_t Length
    );

/*
 * Wait until nothing is staged or in flight. Pending frames are flushed first.
 *
 * IRQL: PASSIVE_LEVEL.
 * Returns TRUE when the pool drained, FALSE on timeout. A timeout is a real
 * failure: the caller must not close the socket or free the pool afterwards.
 */
_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN
IwanNtTxWaitIdle(
    _Inout_ PIWAN_NT_TX Tx,
    _In_ ULONG TimeoutMilliseconds
    );

/*
 * Wait until no frame of RouteIndex is staged, queued or in flight. A route
 * that is being torn down may not leave a send IRP pointing at a socket that is
 * about to close, but waiting for the whole pool would stall the other routes.
 * Pending frames of the route are drained first; IRQL: PASSIVE_LEVEL.
 */
_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN
IwanNtTxWaitRouteIdle(
    _Inout_ PIWAN_NT_TX Tx,
    _In_ uint32_t RouteIndex,
    _In_ ULONG TimeoutMilliseconds
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
ULONG
IwanNtTxInFlight(
    _In_ PIWAN_NT_TX Tx
    );

/* Frames staged but not yet handed to the provider. IRQL: any. */
_IRQL_requires_max_(DISPATCH_LEVEL)
ULONG
IwanNtTxPending(
    _In_ PIWAN_NT_TX Tx
    );

/*
 * The send path claims a slot, copies the packet straight into the slot body
 * (offset IWAN_NT_FRAME_HDR_LEN) and hands the slot over in IWAN_NT_TX_ITEM, so
 * one copy per packet is all that is paid and no shared scratch buffer (and no
 * lock around it) is needed.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
PIWAN_NT_TX_SLOT
IwanNtTxClaimSlot(
    _Inout_ PIWAN_NT_TX Tx
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
void
IwanNtTxAbandonSlot(
    _Inout_ PIWAN_NT_TX Tx,
    _Inout_ PIWAN_NT_TX_SLOT Slot,
    _In_ BOOLEAN CountAsSubmitError
    );

/*
 * Second-level queue. When no slot can be claimed the send path takes a frame
 * buffer instead, copies the packet into it and hands it to IwanNtTxQueueFrame
 * after sealing; the drain thread moves queued frames into slots as they free.
 * Claim and release are O(1) and lock-protected; the queue is the only place a
 * burst is allowed to wait, and a full queue is counted, never silent.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
PUCHAR
IwanNtTxClaimQueueBuffer(
    _Inout_ PIWAN_NT_TX Tx
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
void
IwanNtTxReleaseQueueBuffer(
    _Inout_ PIWAN_NT_TX Tx,
    _Inout_ PUCHAR Buffer
    );

/* Takes ownership of a sealed frame. FALSE means the queue is full. */
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
IwanNtTxQueueFrame(
    _Inout_ PIWAN_NT_TX Tx,
    _In_ uint32_t RouteIndex,
    _Inout_ PUCHAR Buffer,
    _In_ ULONG Length
    );

/* Frames waiting in the second-level queue. IRQL: any. */
_IRQL_requires_max_(DISPATCH_LEVEL)
ULONG
IwanNtTxQueueDepth(
    _In_ PIWAN_NT_TX Tx
    );

/*
 * Give back every slot handed over inside Items that was never accepted. A
 * caller that refuses a whole batch has to return the slots, otherwise the pool
 * shrinks by one slot per refused batch until the tunnel stalls.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
void
IwanNtTxAbandonItems(
    _Inout_ PIWAN_NT_TX Tx,
    _In_reads_(Count) const IWAN_NT_TX_ITEM *Items,
    _In_ ULONG Count
    );

/* Diagnostics: per-packet cost accumulators, in 100 ns units. */
_IRQL_requires_max_(DISPATCH_LEVEL)
void
IwanNtTxAddEnterCost(
    _In_ PIWAN_NT_TX Tx,
    _In_ uint64_t Ticks,
    _In_ uint64_t Count
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
void
IwanNtTxGetCost(
    _In_ PIWAN_NT_TX Tx,
    _Out_ uint64_t *Seal,
    _Out_ uint64_t *Submit,
    _Out_ uint64_t *Count,
    _Out_ uint64_t *Enter,
    _Out_ uint64_t *EnterCount,
    _Out_ uint64_t *LockWait,
    _Out_ uint64_t *LockCount
    );

#ifdef __cplusplus
}
#endif

#endif
