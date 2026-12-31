#ifndef IWAN_NT_IOCTL_H
#define IWAN_NT_IOCTL_H

/*
 * iWAN NT control-plane ABI.
 *
 * This header is shared verbatim with user mode. Its only dependency is
 * iwan_nt_types.h, which supplies the fixed-width integers in both
 * environments (ntddk.h in the kernel, stdint.h everywhere else). Every
 * structure is a fixed-size POD with explicit-width fields and no packing
 * surprises; every multi-byte integer is host order unless a field name says
 * otherwise.
 *
 * Why a control device exists at all: the transport owns the outer UDP socket
 * inside the kernel (WSK), so the user-mode client can no longer bind that
 * port to send OPEN/OPEN_ACK/ECHO/CLOSE by itself. Both directions of the
 * control plane therefore cross this device:
 *
 *   user mode -> kernel : IWAN_NT_IOCTL_SEND_CONTROL writes one complete
 *                         control datagram payload (frame header + signature
 *                         + TLVs) and the transport sends it verbatim on the
 *                         already-bound socket.
 *   kernel -> user mode : IWAN_NT_IOCTL_READ_CONTROL dequeues one complete
 *                         control datagram payload from the bounded ring that
 *                         the receive path fills. Nothing is parsed twice:
 *                         the ring carries the exact bytes that arrived.
 *
 * Ordering is preserved per direction: SEND_CONTROL is serialized by the
 * transport send lock, READ_CONTROL is a single-consumer dequeue. A ring
 * overflow drops the newest control frame and is counted, never blocks.
 */

#include "iwan_nt_types.h"

#ifdef _MSC_VER
#pragma warning(push)
/* The ABI below relies on natural alignment of fixed-width fields. */
#endif

/* Device interface. The symbolic link is what user mode opens. */
#define IWAN_NT_DEVICE_NAME L"\\Device\\IwanNt"
#define IWAN_NT_SYMBOLIC_NAME L"\\DosDevices\\IwanNt"
#define IWAN_NT_WIN32_NAME "\\\\.\\IwanNt"

/*
 * IOCTL encoding. METHOD_BUFFERED (0) is the only method used: every request
 * is small, and buffered I/O gives the driver one system buffer that is valid
 * at PASSIVE_LEVEL and needs no MDL probing.
 */
#define IWAN_NT_IOCTL_DEVICE_TYPE 0x8394u
#define IWAN_NT_METHOD_BUFFERED 0u

#define IWAN_NT_CTL_CODE(function)                                  \
    (((uint32_t)IWAN_NT_IOCTL_DEVICE_TYPE << 16) |                  \
     (((uint32_t)(function)) << 2) | (uint32_t)IWAN_NT_METHOD_BUFFERED)

/* Session parameters, applied after OPEN/OPEN_ACK completes. */
#define IWAN_NT_IOCTL_SET_SESSION IWAN_NT_CTL_CODE(0x800u)
/* Remove the session: every later DATA frame is dropped and counted. */
#define IWAN_NT_IOCTL_CLEAR_SESSION IWAN_NT_CTL_CODE(0x801u)
/* Outer peer endpoint used by SEND_CONTROL and by every encapsulated packet. */
#define IWAN_NT_IOCTL_SET_PEER IWAN_NT_CTL_CODE(0x802u)
/* One complete control datagram payload, sent verbatim (write). */
#define IWAN_NT_IOCTL_SEND_CONTROL IWAN_NT_CTL_CODE(0x803u)
/* Dequeue one complete control datagram payload (read). */
#define IWAN_NT_IOCTL_READ_CONTROL IWAN_NT_CTL_CODE(0x804u)
/* Snapshot of every counter the transport keeps (read). */
#define IWAN_NT_IOCTL_GET_LOCAL \
    IWAN_NT_CTL_CODE(0x806)
#define IWAN_NT_IOCTL_GET_STATS IWAN_NT_CTL_CODE(0x805u)
/*
 * Start or stop the in-kernel handshake. Write returns no payload; stop needs
 * no input either.
 */
#define IWAN_NT_IOCTL_START_PEER IWAN_NT_CTL_CODE(0x807u)
#define IWAN_NT_IOCTL_STOP_PEER IWAN_NT_CTL_CODE(0x808u)
/*
 * The address the server assigned in the last accepted acknowledgement of one
 * route. Optionally takes the 8-byte IWAN_NT_ROUTE_ABI selector: no input
 * reports the selected route, the pre-slot behaviour, and a present selector
 * reports that slot (zeroed when the slot has no peer). Reported only: the IP
 * stack owns the adapter's addresses, so the caller installs the lease where
 * it wants it.
 */
#define IWAN_NT_IOCTL_GET_LEASE IWAN_NT_CTL_CODE(0x809u)
/*
 * Allowed inner prefixes. Write replaces the whole table, so a caller either
 * sends its complete list or clears enforcement with Count = 0. Read returns the
 * table the driver is enforcing.
 */
#define IWAN_NT_IOCTL_SET_PREFIXES IWAN_NT_CTL_CODE(0x80au)
/*
 * Per-route ECF inputs, written by the service.
 *
 * The scheduler needs two values the driver cannot measure before the first
 * ECHO answer: the route's RTT (the service probes it before the session
 * exists) and its weight (nothing on the machine measures NIC capacity). A
 * zero RttUs means "keep using the ECHO measurement"; a zero Weight means 1.
 *
 * IRQL: PASSIVE_LEVEL, and the route does not have to exist yet: the value is
 * stored and applied when the peer comes up.
 */
#define IWAN_NT_IOCTL_SET_AGG_ROUTE IWAN_NT_CTL_CODE(0x80bu)
/*
 * The aggregate scheduler snapshot, read-only.
 *
 * Returns IWAN_NT_AGG_SNAPSHOT (defined in iwan_nt_agg.h, which user mode
 * includes through the user control library) directly as the output buffer:
 * no input, output length at least IWAN_NT_AGG_STATS_STRUCT_SIZE. The layout
 * is part of the ABI and pinned by a _Static_assert in iwan_nt_transport.c:
 *
 *   0    Count        u32   routes reported (always the 8 slots)
 *   4    FlowCount    u32   pinned flows in the table right now
 *   8    HighTier     u32   1 when the last decision used the high tier
 *   12   Disabled     u32   1 when the scheduler has no storage
 *   16   Routes[8]    x 64  IWAN_NT_AGG_ROUTE_STATS per slot
 *
 * A route entry: RouteIndex, Live, RttUs, Weight, PinnedFlows, Reserved
 * (6 x u32 = 24 bytes) then TxBytes, AckedBytes, RateBps, Picks, RrPicks
 * (5 x u64 = 40 bytes). Counters are monotonic since the route was attached;
 * a route going down purges its flows and resets TxBytes/AckedBytes/RateBps.
 * RttUs is what the scheduler scored with (0 = unknown), RateBps is the EWMA
 * and reads 0 until the first 500 ms sample, Picks counts new TCP flows pinned
 * on the route and RrPicks counts packets sent there by weighted round robin.
 */
#define IWAN_NT_IOCTL_GET_AGG_STATS IWAN_NT_CTL_CODE(0x80cu)
#define IWAN_NT_AGG_STATS_STRUCT_SIZE 528u

#define IWAN_NT_SESSION_STRUCT_SIZE 24u
/* 24 -> 28 when RouteIndex was appended; see IWAN_NT_ADDR_ABI below. */
#define IWAN_NT_ADDR_STRUCT_SIZE 28u
#define IWAN_NT_STATS_STRUCT_SIZE 440u
/*
 * Size of IWAN_NT_CREDENTIALS_ABI. It grew from 176 to 184 when RouteIndex and
 * AggregationId were appended, and that growth is the version marker: the
 * control path refuses a shorter input buffer, so an older caller (176 bytes)
 * is rejected instead of having the new tail read as zeros.
 */
#define IWAN_NT_CREDENTIALS_STRUCT_SIZE 184u

/* Field widths inside IWAN_NT_CREDENTIALS_ABI. */
#define IWAN_NT_CREDENTIALS_USER_MAX 64u
#define IWAN_NT_CREDENTIALS_PASSWORD_MAX 64u
/*
 * Per-line salt from the controller's /m/config (24 characters in the
 * deployment). Empty keeps the unsalted 1009 derivation.
 */
#define IWAN_NT_CREDENTIALS_SALT_MAX 40u
/*
 * Highest route a credentials structure may name, plus one. A profile that
 * never aggregates uses RouteIndex 0; the multi-route transport lands later and
 * will hold this many slots. The driver's own bound is
 * IWAN_NT_INGRESS_ROUTE_MAX, which a _Static_assert in iwan_nt_control.c keeps
 * equal to this value.
 */
#define IWAN_NT_CREDENTIALS_ROUTE_MAX 8u

/* Largest control frame accepted in either direction. */
#define IWAN_NT_CONTROL_MAX 512u

/*
 * Credentials for the in-kernel peer.
 *
 * The driver copies them and never hands the pointers back, so the caller may
 * reuse the buffer as soon as the call returns.
 *
 * Layout, byte offsets, and the widths that produce them:
 *
 *   0   User[64]          IWAN_NT_CREDENTIALS_USER_MAX
 *   64  Password[64]      IWAN_NT_CREDENTIALS_PASSWORD_MAX
 *   128 Mtu               uint16_t
 *   130 Reserved0         uint16_t, must be zero
 *   132 Reserved1         uint32_t, must be zero
 *   136 Salt[40]          IWAN_NT_CREDENTIALS_SALT_MAX
 *   176 RouteIndex        uint32_t
 *   180 AggregationId     uint32_t
 *   184 = size            IWAN_NT_CREDENTIALS_STRUCT_SIZE
 *
 * The two route fields are appended last on purpose: an older caller's 176-byte
 * buffer is refused by the size check in the control path rather than having
 * bytes past its end read as a route, and a zero-filled buffer names route 0
 * with no aggregation, which is exactly the pre-aggregation behaviour.
 */
typedef struct _IWAN_NT_CREDENTIALS_ABI {
    uint8_t User[64];
    uint8_t Password[64];
    uint16_t Mtu;
    uint16_t Reserved0;
    uint32_t Reserved1;
    /*
     * The current controller salts the OPEN key material (md5("mw" + user +
     * salt)); a 1009 desktop client sends the unsalted form and is rejected.
     * NUL terminated when non-empty, all zero for the legacy derivation.
     */
    uint8_t Salt[40];
    /*
     * Route slot this handshake belongs to: 0 is the one route of a profile
     * that never aggregates, so a zero-filled request keeps the single-route
     * behaviour byte for byte. 1 .. IWAN_NT_CREDENTIALS_ROUTE_MAX-1 name the
     * additional routes of an aggregation group; the value is passed to the
     * transport that owns that slot and is never part of the wire format.
     */
    uint32_t RouteIndex;
    /*
     * OPEN TLV 0x11 (T_AGG_ID), the aggregation group every route of one
     * virtual NIC sends. 0 omits the TLV, which is the default and the only
     * value safe for the reference deployment: a production server answers an
     * OPEN carrying an unknown TLV with a minimal ACK (sid 0) and no session
     * at all. Non-zero is legal only against a server known to group sessions
     * by this TLV (the in-tree iwan-server). Nothing derives it automatically:
     * a caller that does not ask for aggregation leaves it zero.
     */
    uint32_t AggregationId;
} IWAN_NT_CREDENTIALS_ABI;

typedef struct _IWAN_NT_SESSION_ABI {
    uint16_t Sid;        /* session id from OPEN_ACK */
    uint16_t Reserved0;  /* must be zero */
    uint32_t Token;      /* token from OPEN_ACK */
    uint32_t Encrypted;  /* nonzero: DATA payloads are XOR transformed */
    uint32_t Reserved1;  /* must be zero */
    uint8_t Key[8];      /* XOR key; only read when Encrypted != 0 */
} IWAN_NT_SESSION_ABI;

/*
 * One endpoint, either family. The outer packet is carried by a kernel datagram
 * socket, and which family that socket speaks decides the address width, so the
 * request names the family explicitly instead of guessing from the bytes.
 *
 * Address is in network order for the family named by Family (the first four
 * bytes for IPv4, all sixteen for IPv6); Port is in network order too. ScopeId
 * matters only for IPv6 link-local peers and must be zero otherwise.
 *
 * Layout, byte offsets, and the widths that produce them:
 *
 *   0   Address[16]     uint8_t
 *   16  Port            uint16_t, network order
 *   18  Family          uint16_t, AF_INET or AF_INET6
 *   20  ScopeId         uint32_t
 *   24  RouteIndex      uint32_t
 *   28 = size           IWAN_NT_ADDR_STRUCT_SIZE
 *
 * The route field is appended last on purpose, exactly like the credentials
 * growth: a caller built against the 24-byte shape is refused by the size check
 * in the control path instead of being read past its end, or being silently
 * taken as route 0. A zero-filled request names route 0, the one route of a
 * profile that never aggregates.
 */
typedef struct _IWAN_NT_ADDR_ABI {
    uint8_t Address[16];
    uint16_t Port;
    uint16_t Family;     /* AF_INET or AF_INET6 */
    uint32_t ScopeId;
    /*
     * Route slot the endpoint belongs to: 0 is the single-route default and
     * 1 .. IWAN_NT_CREDENTIALS_ROUTE_MAX-1 name the additional routes. The
     * transport keys the peer, its socket and its session by this value; it is
     * never part of the wire format.
     */
    uint32_t RouteIndex;
} IWAN_NT_ADDR_ABI;

/*
 * Route selector for requests that name a slot but carry no address:
 * CLEAR_SESSION and STOP_PEER. A zero-length input keeps meaning route 0, so a
 * caller from before the multi-route transport still stops the only route it
 * knew about; a present request must be exactly this size, and Reserved must be
 * zero. Both are additive to the ABI, not a change to an existing structure.
 */
#define IWAN_NT_ROUTE_STRUCT_SIZE 8u

typedef struct _IWAN_NT_ROUTE_ABI {
    uint32_t RouteIndex;   /* 0 .. IWAN_NT_CREDENTIALS_ROUTE_MAX-1 */
    uint32_t Reserved;     /* must be zero */
} IWAN_NT_ROUTE_ABI;

/*
 * The SET_AGG_ROUTE request. The plan sketched four 4-byte fields
 * (RouteIndex/RttUs/Weight/Reserved) for 16 bytes; Weight and Flags are 16-bit
 * here so the request carries both without touching the size, and Reserved
 * keeps the structure at 16 bytes whatever a compiler does with alignment.
 */
#define IWAN_NT_AGG_ROUTE_STRUCT_SIZE 16u

typedef struct _IWAN_NT_AGG_ROUTE_ABI {
    uint32_t RouteIndex;   /* 0 .. IWAN_NT_CREDENTIALS_ROUTE_MAX-1 */
    uint32_t RttUs;        /* 0 = unknown: keep using the ECHO measurement */
    uint16_t Weight;       /* 0 = default 1 */
    uint16_t Flags;        /* must be zero */
    uint32_t Reserved;     /* must be zero */
} IWAN_NT_AGG_ROUTE_ABI;

/*
 * One coherent-enough snapshot. The transport writes this from PASSIVE_LEVEL
 * while the receive path may still be counting, so a value can lag by one
 * datagram; no field is ever torn, because each is a naturally aligned 64-bit
 * or 32-bit quantity with a single writer.
 */
#define IWAN_NT_LEASE_STRUCT_SIZE 12u

/* Upper bound on the prefix table, matched by the driver's own define. */
#define IWAN_NT_PREFIX_MAX 32u
#define IWAN_NT_PREFIX_STRUCT_SIZE 24u
#define IWAN_NT_PREFIX_LIST_STRUCT_SIZE 776u

typedef struct _IWAN_NT_LEASE_ABI {
    uint8_t Address[4];   /* network byte order, as it arrived */
    uint8_t Gateway[4];   /* network byte order */
    /*
     * The protocol carries no netmask. The server allocates from one subnet and
     * puts itself in Gateway, so /24 is the only prefix that puts the gateway
     * on link; it is filled in here rather than guessed by every caller.
     */
    uint8_t Prefix;
    uint8_t HasAddress;
    uint8_t HasGateway;
    uint8_t Reserved;
} IWAN_NT_LEASE_ABI;

/*
 * One allowed prefix. Address is in network byte order and the bits outside
 * Length must be zero; the driver drops entries that violate that instead of
 * masking them, because a table that reads differently from the configuration
 * file is worse than a table that is short.
 */
typedef struct _IWAN_NT_PREFIX_ABI {
    uint32_t Family;      /* 4 or 6 */
    uint32_t Length;      /* prefix length in bits */
    uint8_t Address[16];
} IWAN_NT_PREFIX_ABI;

typedef struct _IWAN_NT_PREFIX_LIST_ABI {
    uint32_t Count;       /* entries in Prefixes, at most IWAN_NT_PREFIX_MAX */
    uint32_t Reserved;    /* must be zero */
    IWAN_NT_PREFIX_ABI Prefixes[IWAN_NT_PREFIX_MAX];
} IWAN_NT_PREFIX_LIST_ABI;

typedef struct _IWAN_NT_STATS_ABI {
    uint64_t Receives;             /* datagrams the receive path looked at */
    uint64_t Delivered;            /* inner packets indicated up to NDIS */
    uint64_t BytesDelivered;       /* inner bytes indicated */
    uint64_t QueuedControl;        /* control frames put on the ring */
    uint64_t DroppedNoSession;
    uint64_t DroppedMalformed;
    uint64_t DroppedBadInner;
    uint64_t DroppedControlFull;
    uint64_t DroppedControlTooLarge;
    uint64_t DroppedControlNoRing;
    uint64_t DroppedNoSink;
    uint64_t DroppedSegrt;
    uint64_t DroppedUnknown;
    uint64_t ControlRead;          /* frames dequeued by READ_CONTROL */
    uint64_t ControlSent;          /* frames accepted by SEND_CONTROL */
    uint64_t ControlSendFailed;
    uint64_t TxAccepted;           /* inner packets the miniport accepted */
    uint64_t TxRejected;           /* inner packets the miniport refused */
    uint64_t TxPending;            /* frames staged and waiting for the drain */
    uint64_t TxQueued;             /* frames waiting in the second-level queue */
    uint64_t TxQueueDrops;         /* frames dropped because that queue was full */
    uint64_t TxMaxBatch;           /* largest chain ever handed over in one call */
    uint64_t TxBatches;            /* WskSendMessages calls; accepted/batches = batch size */
    uint64_t RxIndicated;          /* NBLs indicated up */
    uint64_t RxDropped;            /* indications that could not be built */
    uint64_t RxBatches;            /* indications that carried more than one NBL */
    uint32_t TxInFlight;           /* send slots currently owned by WSK */
    uint32_t Reserved0;            /* must be zero */
    uint32_t SessionValid;         /* nonzero: a session is installed */
    uint32_t Running;              /* nonzero: the transport is Running */
    /*
     * Control frames waiting to be read are QueuedControl - ControlRead:
     * QueuedControl counts every successful ring push and ControlRead counts
     * every successful dequeue, and a frame is never dropped after it was
     * queued.
     */

    /*
     * Dropped below the ingress path, in the socket callback itself: a datagram
     * longer than the receive scratch, and one the sink refused. Both are counted
     * here because a drop with no counter is indistinguishable from an idle link.
     */
    uint64_t RxOversize;
    uint64_t RxSinkErrors;

    /*
     * What the in-kernel handshake is doing. Without these the only way to tell
     * "the server never answered" from "we never asked" is a packet capture.
     */
    uint64_t PeerOpens;            /* OPEN frames sent */
    uint64_t PeerEchoes;           /* ECHOREQ frames sent */
    uint64_t PeerEchoAnswers;      /* ECHORESP frames accepted */
    uint64_t PeerRejects;          /* OPEN_REJECT frames accepted */
    uint64_t PeerCloses;           /* CLOSE frames accepted */
    uint64_t PeerForeign;          /* control frames that failed the signature */
    uint64_t PeerTimeouts;         /* 15 s of silence while up */
    uint32_t PeerState;            /* nonzero: the peer believes it is up */
    uint32_t PeerReady;            /* nonzero: the handshake is running */
    uint32_t PeerDelayCurrent;     /* microseconds, last ECHORESP RTT */
    uint32_t PeerDelayMinimum;
    uint32_t PeerDelayMaximum;

    /*
     * Sizes, in bytes, from three different places: what the control tool told
     * the driver about the carrier, what the adapter advertises to NDIS, and
     * what the peer stated in its acknowledgement. EffectiveMtu is fixed at
     * adapter init, so a smaller PeerMtu only narrows the send limit until the
     * adapter is restarted.
     */
    uint32_t CarrierMtu;
    uint32_t EffectiveMtu;
    uint32_t PeerMtu;
    /* Inner packets refused because they exceed the negotiated size. */
    uint32_t MtuDropped;
    /* Entries the adapter is enforcing; zero means the check is open. */
    uint32_t PrefixCount;
    /* Inner packets whose source address was outside the allowed prefixes. */
    uint64_t RxNotAllowed;
    uint64_t TxNotAllowed;
    uint64_t RxZeroCopy;
    uint64_t RxCopied;
    /*
     * Per-packet cost accounting in 100 ns units, summed over the run: staging
     * (copy + header + XOR + list splice) and the provider call. Divide by
     * CostCount for the per-packet figure. Diagnostics only.
     */
    uint64_t CostSeal;
    uint64_t CostSubmit;
    uint64_t CostCount;
    /* Wall time the miniport send entry took, and the NBLs it covered. */
    uint64_t CostEnter;
    uint64_t CostEnterCount;
    uint64_t CostLock;             /* time waited for the send pool lock, 100ns */
    uint64_t CostLockCount;
    uint64_t CostRx;               /* per datagram: decapsulation plus indication */
    uint64_t CostRxCount;
} IWAN_NT_STATS_ABI;

/*
 * The sizes are part of the contract: if a field is ever added or a compiler
 * pads a structure differently, both sides must fail loudly rather than write
 * past a buffer one of them sized from the other's belief.
 */
_Static_assert(sizeof(IWAN_NT_SESSION_ABI) == IWAN_NT_SESSION_STRUCT_SIZE,
               "SESSION ABI size changed");
/*
 * GET_LOCAL returns the address the transport is bound to, in the same shape as
 * the peer request: the port is the part that matters, because it is chosen by
 * the provider and cannot be predicted from user mode.
 */
_Static_assert(sizeof(IWAN_NT_ADDR_ABI) == IWAN_NT_ADDR_STRUCT_SIZE,
               "address ABI size changed");
_Static_assert(sizeof(IWAN_NT_ROUTE_ABI) == IWAN_NT_ROUTE_STRUCT_SIZE,
               "route ABI size changed");
_Static_assert(sizeof(IWAN_NT_AGG_ROUTE_ABI) == IWAN_NT_AGG_ROUTE_STRUCT_SIZE,
               "agg route ABI size changed");
_Static_assert(sizeof(IWAN_NT_STATS_ABI) == IWAN_NT_STATS_STRUCT_SIZE,
               "STATS ABI size changed");
_Static_assert(sizeof(IWAN_NT_PREFIX_ABI) == IWAN_NT_PREFIX_STRUCT_SIZE,
               "prefix ABI size changed");
_Static_assert(sizeof(IWAN_NT_PREFIX_LIST_ABI) == IWAN_NT_PREFIX_LIST_STRUCT_SIZE,
               "prefix list ABI size changed");

_Static_assert(sizeof(IWAN_NT_LEASE_ABI) == IWAN_NT_LEASE_STRUCT_SIZE,
               "lease ABI size changed");

_Static_assert(sizeof(IWAN_NT_CREDENTIALS_ABI) == IWAN_NT_CREDENTIALS_STRUCT_SIZE,
               "credentials ABI size changed");

#ifdef _MSC_VER
#pragma warning(pop)
#endif

#endif
