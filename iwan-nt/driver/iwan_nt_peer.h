#ifndef IWAN_NT_PEER_H
#define IWAN_NT_PEER_H

/*
 * The handshake as a state machine, with no Windows dependency.
 *
 * The point of separating it is testability: retry timing, what a rejection means,
 * and what happens when a CLOSE arrives mid-session are decisions that are far
 * cheaper to check on the host than on a guest with a driver loaded. Callers feed
 * it the clock and the frames that arrive, and it tells them which frame to send.
 *
 * Three states only:
 *
 *   Down        -- send OPEN, wait for OPEN_ACK / OPEN_REJECT
 *   Up          -- session installed, send ECHO on its own timer
 *   (back Down) -- on rejection, close, or the caller clearing it
 */

#include "iwan_nt_types.h"

#include "iwan_nt_session.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IWAN_NT_PEER_OPEN_MS 2000u
#define IWAN_NT_PEER_ECHO_MS 2000u
/*
 * How often the driver looks at the peer state. The protocol works in seconds,
 * so a 100 ms tick is only about promptness: it decides how late a keepalive can
 * be, not whether the peer stays up.
 */
#define IWAN_NT_PEER_TICK_MS 100u

/*
 * The deployed client gives up on a session that has been silent this long,
 * counting from the last frame it accepted rather than from the last frame it
 * sent: a peer that stopped answering is gone even if the socket still accepts
 * our writes.
 */
#define IWAN_NT_PEER_DATA_TIMEOUT_MS 15000u

/*
 * Seed for the minimum delay, matching the reference client: it starts at five
 * seconds and only ever shrinks, so a tunnel that never answers shows the seed
 * instead of an implausible zero.
 */
#define IWAN_NT_PEER_RTT_SEED_US 5000000u

/*
 * A round trip above this is treated as a stale tick (the peer echoed an old
 * request, or the clock source jumped) rather than as a real measurement.
 */
#define IWAN_NT_PEER_RTT_MAX_US 60000000u

typedef enum _IWAN_NT_PEER_STATE {
    IwanNtPeerDown = 0,
    IwanNtPeerUp
} IWAN_NT_PEER_STATE;

typedef enum _IWAN_NT_PEER_EVENT {
    IwanNtPeerEventNone = 0,
    IwanNtPeerEventEstablished,
    IwanNtPeerEventRejected,
    IwanNtPeerEventClosed,
    IwanNtPeerEventEchoAnswer,
    IwanNtPeerEventTimeout,
    IwanNtPeerEventFault
} IWAN_NT_PEER_EVENT;

/*
 * What the peer handed us in its acknowledgement. The protocol carries no
 * netmask, so the caller has to pick one; the server hands out addresses from
 * one subnet and puts itself in the gateway field.
 */
typedef struct _IWAN_NT_PEER_LEASE {
    int HasAddress;
    uint8_t Address[4];   /* network byte order, exactly as it arrived */
    int HasGateway;
    uint8_t Gateway[4];   /* network byte order */
} IWAN_NT_PEER_LEASE;

typedef struct _IWAN_NT_PEER {
    /* Configuration, copied in at initialize so the caller owns no pointers. */
    char User[64];
    char Password[64];
    /* Per-line salt from /m/config; empty means the unsalted 1009 derivation. */
    char Salt[32];
    uint16_t Mtu;
    /*
     * Which route slot this handshake owns, and the aggregation group its OPENs
     * carry (0 = omit the TLV). Both default to zero, i.e. the single route
     * with no aggregation; SetRoute is the only writer. The transport turns
     * RouteIndex into the session-table key when the handshake comes up.
     */
    uint32_t RouteIndex;
    uint32_t AggregationId;

    /* Session, valid while State == Up. */
    uint16_t Sid;
    uint32_t Token;
    uint32_t Encrypted;
    uint8_t Key[8];

    /*
     * The address the server handed us, and the gateway it wants us to use. They
     * are reported rather than applied: installing routes is the caller's job.
     */
    uint16_t MtuFromPeer;
    int HasAddress;
    uint8_t Address[4];
    int HasGateway;
    uint8_t Gateway[4];

    IWAN_NT_PEER_STATE State;
    int EverEstablished;

    /*
     * Microsecond delays the peer reported in its last keepalive answer; they are
     * the only reachability evidence stronger than "a send was accepted".
     */
    uint32_t DelayCurrent;
    uint32_t DelayMinimum;
    uint32_t DelayMaximum;

    /* Last accepted frame, for the data timeout above. */
    uint64_t LastAcceptedMs;
    uint64_t NextActionMs;
    uint32_t Opens;
    uint32_t Echoes;
    uint32_t EchoAnswers;
    uint32_t Rejects;
    uint32_t Closes;
    uint32_t ForeignFrames;
    uint32_t Timeouts;
    IWAN_NT_SESSION_RESULT Fault;
} IWAN_NT_PEER;

/* Returns nonzero on success; a name or password that does not fit is a bug. */
int
IwanNtPeerInitialize(
    IWAN_NT_PEER *Handshake,
    const char *User,
    const char *Password,
    uint16_t Mtu,
    uint64_t NowMs
    );

/* Copy the controller's per-line salt in; call before the first tick. */
int
IwanNtPeerSetSalt(
    IWAN_NT_PEER *Handshake,
    const char *Salt
    );

/*
 * Record the route slot and aggregation id; call before the first tick.
 *
 * The caller validates RouteIndex against its own route bound. A handshake that
 * never calls this keeps 0/0, which is the pre-aggregation shape.
 */
int
IwanNtPeerSetRoute(
    IWAN_NT_PEER *Handshake,
    uint32_t RouteIndex,
    uint32_t AggregationId
    );

/*
 * Ask for the frame that is due now. Returns 1 and fills Buffer when one is due,
 * 0 when nothing is due. The caller sends it and does not retry on its own: the
 * timer inside the state machine is the only retry clock.
 */
int
IwanNtPeerTick(
IWAN_NT_PEER *Handshake,
    uint64_t NowMs,
    uint64_t NowMicros,
    uint8_t *Buffer,
    size_t Capacity,
    size_t *Length
    );

/* Feed one received control frame; returns what changed, if anything. */
/*
 * Does this datagram belong to the peer rather than to the data path?
 *
 * Only the control types the peer knows are claimed; everything else is payload
 * and goes to the ingress pipeline. Kept separate from OnFrame so the transport
 * can decide without parsing twice.
 */
int
IwanNtPeerWantsFrame(
    const IWAN_NT_PEER *Peer,
    const uint8_t *Frame,
    size_t Length
    );

IWAN_NT_PEER_EVENT
IwanNtPeerOnFrame(
IWAN_NT_PEER *Handshake,
    const uint8_t *Frame,
    size_t Length,
    uint64_t NowMs,
    uint64_t NowMicros
    );

/*
 * Copy out the address the server assigned in the last accepted ACK. Reported,
 * never applied: the adapter's addresses belong to the IP stack, so the caller
 * installs them.
 */
void
IwanNtPeerGetLease(
    const IWAN_NT_PEER *Handshake,
    IWAN_NT_PEER_LEASE *Lease
    );

/* Drop the session at the caller's request, keeping the retry clock. */
void
IwanNtPeerReset(
IWAN_NT_PEER *Handshake,
    uint64_t NowMs
    );

#ifdef __cplusplus
}
#endif

#endif
