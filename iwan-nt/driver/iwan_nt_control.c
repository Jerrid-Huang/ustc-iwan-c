#include "iwan_nt_control.h"

#define IWAN_NT_TAG_CONTROL 'ncNI'

/* Protocol minimum: 8-byte frame header plus the 16-byte control signature. */
#define IWAN_NT_CONTROL_MIN_BYTES (8u + 16u)

/*
 * The route bound the ABI publishes and the one the receive table is sized by
 * must agree: a RouteIndex the control path accepts has to be addressable in
 * the ingress, or a valid request would install a session nowhere.
 */
_Static_assert(IWAN_NT_CREDENTIALS_ROUTE_MAX == IWAN_NT_INGRESS_ROUTE_MAX,
               "credentials route bound and ingress route bound differ");
_Static_assert(IWAN_NT_CREDENTIALS_ROUTE_MAX == IWAN_NT_ROUTE_MAX,
               "credentials route bound and route table bound differ");

typedef struct _IWAN_NT_CONTROL_STATE {
    EX_RUNDOWN_REF AdapterRundown;
    KSPIN_LOCK AdapterLock;
    PIWAN_NT_TRANSPORT Transport;
    IWAN_NT_CONTROL_COUNTER_SOURCE Source;
    BOOLEAN AdapterAttached;
    BOOLEAN RundownCompleted;
    NDIS_HANDLE DeviceHandle;
    PDEVICE_OBJECT DeviceObject;
    BOOLEAN Registered;
} IWAN_NT_CONTROL_STATE;

static IWAN_NT_CONTROL_STATE g_Control;
static PDRIVER_DISPATCH g_MajorFunctions[IRP_MJ_MAXIMUM_FUNCTION + 1];

/*
 * Read the transport pointer without letting a concurrent detach free it: the
 * caller must already hold a rundown reference.
 */
static PIWAN_NT_TRANSPORT
IwanNtControlTransportLocked(
    _Out_opt_ IWAN_NT_CONTROL_COUNTER_SOURCE *Source
    )
{
    KIRQL oldIrql;
    PIWAN_NT_TRANSPORT transport;

    KeAcquireSpinLock(&g_Control.AdapterLock, &oldIrql);
    transport = g_Control.Transport;
    if (Source != NULL) {
        *Source = g_Control.Source;
    }
    KeReleaseSpinLock(&g_Control.AdapterLock, oldIrql);

    return transport;
}

/*
 * Tell the adapter whether a session exists. Called with the rundown
 * reference held, so the source may not disappear underneath us.
 */
static VOID
IwanNtControlNotifySession(
    _In_ int Valid
    )
{
    IWAN_NT_CONTROL_COUNTER_SOURCE source;

    RtlZeroMemory(&source, sizeof(source));
    (void)IwanNtControlTransportLocked(&source);
    if (source.SessionChanged != NULL) {
        source.SessionChanged(source.Context, Valid);
    }
}

/*
 * Every request runs the same preamble: one rundown reference, one transport
 * pointer, and one guaranteed release on the way out.
 */
static NTSTATUS
IwanNtControlBegin(
    _Out_ PIWAN_NT_TRANSPORT *Transport
    )
{
    *Transport = NULL;

    if (g_Control.Registered == FALSE) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (ExAcquireRundownProtection(&g_Control.AdapterRundown) == FALSE) {
        return STATUS_DEVICE_NOT_READY;
    }

    *Transport = IwanNtControlTransportLocked(NULL);
    if (*Transport == NULL) {
        ExReleaseRundownProtection(&g_Control.AdapterRundown);
        return STATUS_DEVICE_NOT_READY;
    }

    return STATUS_SUCCESS;
}

static VOID
IwanNtControlEnd(
    VOID
    )
{
    ExReleaseRundownProtection(&g_Control.AdapterRundown);
}

static NTSTATUS
IwanNtControlSetSession(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    const IWAN_NT_SESSION_ABI *request;
    IWAN_NT_INGRESS_SESSION session;
    PIWAN_NT_TRANSPORT transport;
    NTSTATUS status;

    if (Stack->Parameters.DeviceIoControl.InputBufferLength <
        IWAN_NT_SESSION_STRUCT_SIZE) {
        return STATUS_INVALID_PARAMETER;
    }
    request = (const IWAN_NT_SESSION_ABI *)Irp->AssociatedIrp.SystemBuffer;
    if (request == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /*
     * Copy field by field: user mode supplied this buffer, and the session
     * structure the transport keeps is a different (kernel) shape.
     *
     * This manual path exists for diagnostics and stays on route 0: the session
     * ABI has no route field, and the route a handshake owns arrives with the
     * credentials through START_PEER. A zero route installs exactly the session
     * SET_SESSION always installed.
     */
    RtlZeroMemory(&session, sizeof(session));
    session.RouteIndex = 0u;
    session.Sid = request->Sid;
    session.Token = request->Token;
    session.Encrypted = (request->Encrypted != 0) ? 1 : 0;
    if (session.Encrypted != 0) {
        RtlCopyMemory(session.Key, request->Key, sizeof(session.Key));
    }

    IwanNtTransportSetSession(transport, &session);
    RtlZeroMemory(&session, sizeof(session));

    IwanNtControlNotifySession(1);

    IwanNtControlEnd();
    return STATUS_SUCCESS;
}

/*
 * Route selector used by CLEAR_SESSION, STOP_PEER and GET_LEASE. All three
 * requests existed before the transport had slots and took no input; no input
 * keeps meaning DefaultRoute, so an old caller still reaches the only route it
 * knew (0 for the commands, the selected route for the lease). A present
 * request must be exactly the selector: a longer buffer is a build mismatch,
 * not a route value to guess at.
 */
static NTSTATUS
IwanNtControlRouteRequest(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_ uint32_t DefaultRoute,
    _Out_ uint32_t *RouteIndex
    )
{
    const IWAN_NT_ROUTE_ABI *request;
    ULONG length = Stack->Parameters.DeviceIoControl.InputBufferLength;

    *RouteIndex = DefaultRoute;
    if (length == 0) {
        return STATUS_SUCCESS;
    }
    if (length != IWAN_NT_ROUTE_STRUCT_SIZE) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    request = (const IWAN_NT_ROUTE_ABI *)Irp->AssociatedIrp.SystemBuffer;
    if (request == NULL || request->Reserved != 0 ||
        request->RouteIndex >= IWAN_NT_CREDENTIALS_ROUTE_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    *RouteIndex = request->RouteIndex;
    return STATUS_SUCCESS;
}

static NTSTATUS
IwanNtControlClearSession(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    PIWAN_NT_TRANSPORT transport;
    NTSTATUS status;
    uint32_t route;

    status = IwanNtControlRouteRequest(Irp, Stack, 0, &route);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    IwanNtTransportClearSession(transport, route);

    IwanNtControlNotifySession(0);

    IwanNtControlEnd();
    return STATUS_SUCCESS;
}

static NTSTATUS
IwanNtControlSetPeer(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
const IWAN_NT_ADDR_ABI *request;
IWAN_NT_SOCKADDR remote;
PIWAN_NT_TRANSPORT transport;
NTSTATUS status;

if (Stack->Parameters.DeviceIoControl.InputBufferLength <
    IWAN_NT_ADDR_STRUCT_SIZE) {
    return STATUS_INVALID_PARAMETER;
}
request = (const IWAN_NT_ADDR_ABI *)Irp->AssociatedIrp.SystemBuffer;
    if (request == NULL || request->Port == 0 || request->ScopeId != 0 ||
        request->RouteIndex >= IWAN_NT_CREDENTIALS_ROUTE_MAX) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(&remote, sizeof(remote));
    if (request->Family == (uint16_t)AF_INET) {
        remote.V4.sin_family = (ADDRESS_FAMILY)AF_INET;
        remote.V4.sin_port = request->Port;
        /*
         * Copy the address as bytes instead of naming a union member: the WDK
         * spells the kernel-side field differently from winsock2.h, and the
         * wire value is opaque here anyway.
         */
        RtlCopyMemory(&remote.V4.sin_addr, request->Address, 4);
    } else if (request->Family == (uint16_t)AF_INET6) {
        remote.V6.sin6_family = (ADDRESS_FAMILY)AF_INET6;
        remote.V6.sin6_port = request->Port;
        RtlCopyMemory(&remote.V6.sin6_addr, request->Address, 16);
    } else {
        return STATUS_INVALID_PARAMETER;
    }

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IwanNtTransportSetPeer(transport, request->RouteIndex, &remote);
    IwanNtControlEnd();
    return status;
}

static NTSTATUS
IwanNtControlSendControlFrame(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    const uint8_t *frame;
    ULONG length;
    PIWAN_NT_TRANSPORT transport;
    NTSTATUS status;

    length = Stack->Parameters.DeviceIoControl.InputBufferLength;
    if (length < IWAN_NT_CONTROL_MIN_BYTES || length > IWAN_NT_CONTROL_MAX) {
        return STATUS_INVALID_PARAMETER;
    }

    frame = (const uint8_t *)Irp->AssociatedIrp.SystemBuffer;
    if (frame == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* The bytes leave untouched; the transport only frames them for WSK. */
    status = IwanNtTransportSendControl(transport, frame, (size_t)length);

    IwanNtControlEnd();
    return status;
}

static NTSTATUS
IwanNtControlReadControlFrame(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    PIWAN_NT_TRANSPORT transport;
    size_t capacity;
    size_t length = 0;
    size_t required = 0;
    NTSTATUS status;

    capacity = (size_t)Stack->Parameters.DeviceIoControl.OutputBufferLength;
    if (capacity == 0 || Irp->AssociatedIrp.SystemBuffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (capacity > IWAN_NT_CONTROL_MAX) {
        capacity = IWAN_NT_CONTROL_MAX;
    }

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IwanNtTransportReadControl(
        transport, (uint8_t *)Irp->AssociatedIrp.SystemBuffer, capacity,
        &length, &required);

    IwanNtControlEnd();

    if (status == STATUS_BUFFER_TOO_SMALL) {
        Irp->IoStatus.Information = (ULONG_PTR)required;
        return status;
    }
    if (!NT_SUCCESS(status)) {
        return status;
    }

    Irp->IoStatus.Information = (ULONG_PTR)length;
    return STATUS_SUCCESS;
}

static NTSTATUS
IwanNtControlGetLocal(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    IWAN_NT_ADDR_ABI *reply;
    PIWAN_NT_TRANSPORT transport;
    IWAN_NT_SOCKADDR local;
    NTSTATUS status;
    uint16_t port;
    uint16_t family;

    if (Stack->Parameters.DeviceIoControl.OutputBufferLength <
        IWAN_NT_ADDR_STRUCT_SIZE) {
        Irp->IoStatus.Information = (ULONG_PTR)IWAN_NT_ADDR_STRUCT_SIZE;
        return STATUS_BUFFER_TOO_SMALL;
    }
    reply = (IWAN_NT_ADDR_ABI *)Irp->AssociatedIrp.SystemBuffer;
    if (reply == NULL || Irp->AssociatedIrp.SystemBuffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (IwanNtTransportGetLocal(transport, 0u, &local) == FALSE) {
        IwanNtControlEnd();
        return STATUS_DEVICE_NOT_READY;
    }

    /*
     * The ABI carries the address in network order, the same way SET_PEER takes
     * it, so both ends of the exchange read the same bytes.
     */
    RtlZeroMemory(reply, sizeof(*reply));
    family = IwanNtAddrFamily(&local);
    if (family == (uint16_t)AF_INET6) {
        RtlCopyMemory(reply->Address, &local.V6.sin6_addr, 16);
        RtlCopyMemory(&port, &local.V6.sin6_port, sizeof(port));
    } else {
        RtlCopyMemory(reply->Address, &local.V4.sin_addr, 4);
        RtlCopyMemory(&port, &local.V4.sin_port, sizeof(port));
    }
    reply->Port = port;
    reply->Family = family;
    reply->ScopeId = 0;
    reply->RouteIndex = 0;

    IwanNtControlEnd();

    Irp->IoStatus.Information = (ULONG_PTR)sizeof(*reply);
    return STATUS_SUCCESS;
}

static NTSTATUS
IwanNtControlGetLease(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    IWAN_NT_LEASE_ABI *reply;
    IWAN_NT_PEER_LEASE peer;
    PIWAN_NT_TRANSPORT transport;
    uint32_t route;
    NTSTATUS status;

    if (Stack->Parameters.DeviceIoControl.OutputBufferLength <
        IWAN_NT_LEASE_STRUCT_SIZE) {
        Irp->IoStatus.Information = (ULONG_PTR)IWAN_NT_LEASE_STRUCT_SIZE;
        return STATUS_BUFFER_TOO_SMALL;
    }
    reply = (IWAN_NT_LEASE_ABI *)Irp->AssociatedIrp.SystemBuffer;
    if (reply == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = IwanNtControlRouteRequest(Irp, Stack, IWAN_NT_ROUTE_NONE, &route);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlZeroMemory(&peer, sizeof(peer));
    IwanNtTransportGetLease(transport, route, &peer);
    RtlZeroMemory(reply, sizeof(*reply));
    if (peer.HasAddress != 0) {
        RtlCopyMemory(reply->Address, peer.Address, 4);
        reply->HasAddress = 1;
        /* See the ABI comment: the wire carries no netmask. */
        reply->Prefix = 24u;
    }
    if (peer.HasGateway != 0) {
        RtlCopyMemory(reply->Gateway, peer.Gateway, 4);
        reply->HasGateway = 1;
    }

    IwanNtControlEnd();

    Irp->IoStatus.Information = (ULONG_PTR)sizeof(*reply);
    return STATUS_SUCCESS;
}

static NTSTATUS
IwanNtControlGetStats(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    IWAN_NT_CONTROL_COUNTER_SOURCE source;
    IWAN_NT_STATS_ABI *stats;
    PIWAN_NT_TRANSPORT transport;
    uint64_t txAccepted = 0;
    uint64_t txRejected = 0;
    uint64_t rxIndicated = 0;
    uint64_t rxDropped = 0;
    uint64_t rxBatches = 0;
    uint32_t carrierMtu = 0;
    uint32_t effectiveMtu = 0;
    uint32_t peerMtu = 0;
    uint32_t mtuDropped = 0;
    uint32_t prefixCount = 0;
    uint64_t rxNotAllowed = 0;
    uint64_t txNotAllowed = 0;
    uint64_t rxZeroCopy = 0;
    uint64_t rxCopied = 0;
    NTSTATUS status;

    if (Stack->Parameters.DeviceIoControl.OutputBufferLength <
        IWAN_NT_STATS_STRUCT_SIZE) {
        Irp->IoStatus.Information = (ULONG_PTR)IWAN_NT_STATS_STRUCT_SIZE;
        return STATUS_BUFFER_TOO_SMALL;
    }

    stats = (IWAN_NT_STATS_ABI *)Irp->AssociatedIrp.SystemBuffer;
    if (stats == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlZeroMemory(stats, sizeof(*stats));
    IwanNtTransportGetStats(transport, stats);

    /*
     * The adapter counters live with the adapter, so ask the registered
     * source. Holding the rundown reference keeps it alive for this call.
     */
    RtlZeroMemory(&source, sizeof(source));
    (void)IwanNtControlTransportLocked(&source);
    if (source.Query != NULL) {
        source.Query(
            source.Context, &txAccepted, &txRejected, &rxIndicated,
            &rxDropped, &rxBatches);
        stats->TxAccepted = txAccepted;
        stats->TxRejected = txRejected;
        stats->RxIndicated = rxIndicated;
        stats->RxDropped = rxDropped;
        stats->RxBatches = rxBatches;
        if (source.MtuQuery != NULL) {
            source.MtuQuery(source.Context, &carrierMtu, &effectiveMtu,
                            &peerMtu, &mtuDropped, &prefixCount,
                            &rxNotAllowed, &txNotAllowed, &rxZeroCopy, &rxCopied);
            stats->CarrierMtu = carrierMtu;
            stats->EffectiveMtu = effectiveMtu;
            stats->PeerMtu = peerMtu;
            stats->MtuDropped = mtuDropped;
            stats->PrefixCount = prefixCount;
            stats->RxNotAllowed = rxNotAllowed;
            stats->TxNotAllowed = txNotAllowed;
            stats->RxZeroCopy = rxZeroCopy;
            stats->RxCopied = rxCopied;
        }
    }

    IwanNtControlEnd();

    Irp->IoStatus.Information = (ULONG_PTR)sizeof(*stats);
    return STATUS_SUCCESS;
}

static NTSTATUS
IwanNtControlStartPeer(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    const IWAN_NT_CREDENTIALS_ABI *request;
    PIWAN_NT_TRANSPORT transport;
    NTSTATUS status;
    char user[IWAN_NT_CREDENTIALS_USER_MAX];
    char password[IWAN_NT_CREDENTIALS_USER_MAX];

    /*
     * STRUCT_SIZE is 184 since RouteIndex and AggregationId were appended, and
     * it doubles as the version marker: a caller built against the 176-byte
     * shape is refused here instead of having its request read past the end, or
     * its missing tail treated as route 0. A larger buffer is accepted because
     * the tail is ignored.
     */
    if (Stack->Parameters.DeviceIoControl.InputBufferLength <
        IWAN_NT_CREDENTIALS_STRUCT_SIZE) {
        return STATUS_INVALID_PARAMETER;
    }
    request = (const IWAN_NT_CREDENTIALS_ABI *)Irp->AssociatedIrp.SystemBuffer;
    if (request == NULL || request->Mtu == 0 ||
        request->RouteIndex >= IWAN_NT_CREDENTIALS_ROUTE_MAX) {
        /*
         * A route index past the last slot would install a session the receive
         * path can never look up, so it is refused where it enters rather than
         * dropped silently later.
         */
        return STATUS_INVALID_PARAMETER;
    }

    /*
     * The ABI carries fixed-width, not necessarily terminated fields, so copy
     * with an explicit terminator instead of trusting the caller.
     */
    RtlZeroMemory(user, sizeof(user));
    RtlZeroMemory(password, sizeof(password));
    RtlCopyMemory(user, request->User, sizeof(request->User) - 1);
    RtlCopyMemory(password, request->Password, sizeof(request->Password) - 1);

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IwanNtTransportStartPeer(transport, request->RouteIndex,
                                      user, password,
                                      (const char *)request->Salt,
                                      request->Mtu, request->AggregationId);
    if (NT_SUCCESS(status)) {
        /* The peer drives the session now, so the manual one must not linger. */
        IwanNtControlNotifySession(0);
    }
    IwanNtControlEnd();

    RtlZeroMemory(password, sizeof(password));
    return status;
}

/*
 * Replace the allowed prefix table. Write replaces, read reports: a caller that
 * only sends the new entries never has to know the old ones, and a caller that
 * wants to clear enforcement writes a list with Count = 0.
 */
static NTSTATUS
IwanNtControlSetPrefixes(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    IWAN_NT_CONTROL_COUNTER_SOURCE source;
    const IWAN_NT_PREFIX_LIST_ABI *list;
    IWAN_NT_PREFIX_LIST_ABI *output;
    PIWAN_NT_TRANSPORT transport;
    ULONG accepted = 0;
    NTSTATUS status;

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    RtlZeroMemory(&source, sizeof(source));
    (void)IwanNtControlTransportLocked(&source);

    /*
     * Direction is decided by the input length, not by the output length: the
     * buffered ioctl path passes the same buffer in and out, so a write also has
     * a non-zero output length.
     */
    if (Stack->Parameters.DeviceIoControl.InputBufferLength == 0) {
        if (Stack->Parameters.DeviceIoControl.OutputBufferLength <
            sizeof(IWAN_NT_PREFIX_LIST_ABI)) {
            IwanNtControlEnd();
            return STATUS_BUFFER_TOO_SMALL;
        }
        if (source.PrefixQuery == NULL) {
            IwanNtControlEnd();
            return STATUS_NOT_SUPPORTED;
        }
        output = (IWAN_NT_PREFIX_LIST_ABI *)Irp->AssociatedIrp.SystemBuffer;
        if (output == NULL) {
            IwanNtControlEnd();
            return STATUS_INVALID_PARAMETER;
        }
        output->Reserved = 0;
        source.PrefixQuery(source.Context, output);
        Irp->IoStatus.Information = sizeof(IWAN_NT_PREFIX_LIST_ABI);
        IwanNtControlEnd();
        return STATUS_SUCCESS;
    }

    if (source.PrefixSet == NULL) {
        IwanNtControlEnd();
        return STATUS_NOT_SUPPORTED;
    }
    if (Stack->Parameters.DeviceIoControl.InputBufferLength !=
        sizeof(IWAN_NT_PREFIX_LIST_ABI)) {
        IwanNtControlEnd();
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    list = (const IWAN_NT_PREFIX_LIST_ABI *)Irp->AssociatedIrp.SystemBuffer;
    if (list->Count > IWAN_NT_PREFIX_MAX || list->Reserved != 0) {
        IwanNtControlEnd();
        return STATUS_INVALID_PARAMETER;
    }
    status = source.PrefixSet(source.Context, list, &accepted);
    if (NT_SUCCESS(status) && source.PrefixQuery != NULL &&
        Stack->Parameters.DeviceIoControl.OutputBufferLength >=
            sizeof(IWAN_NT_PREFIX_LIST_ABI)) {
        /*
         * Return what the adapter actually kept, not what the caller sent: a
         * partial install is not an error, and the only way to notice a rejected
         * entry is to see the table that came back.
         */
        output = (IWAN_NT_PREFIX_LIST_ABI *)Irp->AssociatedIrp.SystemBuffer;
        if (output != NULL) {
            output->Count = 0;
            output->Reserved = 0;
            source.PrefixQuery(source.Context, output);
            Irp->IoStatus.Information = sizeof(IWAN_NT_PREFIX_LIST_ABI);
        }
    }
    IwanNtControlEnd();
    (void)accepted;
    return status;
}

static NTSTATUS
IwanNtControlStopPeer(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    PIWAN_NT_TRANSPORT transport;
    NTSTATUS status;
    uint32_t route;

    status = IwanNtControlRouteRequest(Irp, Stack, 0, &route);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    IwanNtTransportStopPeer(transport, route);
    IwanNtControlEnd();
    return STATUS_SUCCESS;
}

/*
 * SET_AGG_ROUTE: the service's per-route ECF inputs.
 *
 * The scheduler needs the route's RTT before the first ECHO answer and a
 * weight nothing in the driver can measure; both are stored here and applied
 * when the peer is (or becomes) up. The route does not have to exist yet.
 */
static NTSTATUS
IwanNtControlSetAggRoute(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    const IWAN_NT_AGG_ROUTE_ABI *request;
    PIWAN_NT_TRANSPORT transport;
    NTSTATUS status;

    if (Stack->Parameters.DeviceIoControl.InputBufferLength <
        IWAN_NT_AGG_ROUTE_STRUCT_SIZE) {
        return STATUS_INVALID_PARAMETER;
    }
    request = (const IWAN_NT_AGG_ROUTE_ABI *)Irp->AssociatedIrp.SystemBuffer;
    if (request == NULL ||
        request->RouteIndex >= IWAN_NT_CREDENTIALS_ROUTE_MAX ||
        request->Flags != 0u || request->Reserved != 0u) {
        return STATUS_INVALID_PARAMETER;
    }

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IwanNtTransportSetAggRoute(transport, request->RouteIndex,
                                        request->RttUs, request->Weight);

    IwanNtControlEnd();
    return status;
}
/*
 * GET_AGG_STATS: copy the ECF scheduler snapshot into the output buffer.
 *
 * No input is read; the output is the whole IWAN_NT_AGG_SNAPSHOT. The counters
 * are diagnostics, so the copy happens under the scheduler lock and may lag the
 * wire by one packet.
 */
static NTSTATUS
IwanNtControlGetAggStats(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    PIWAN_NT_AGG_SNAPSHOT out;
    PIWAN_NT_TRANSPORT transport;
    NTSTATUS status;

    if (Stack->Parameters.DeviceIoControl.OutputBufferLength <
        IWAN_NT_AGG_STATS_STRUCT_SIZE) {
        Irp->IoStatus.Information = (ULONG_PTR)IWAN_NT_AGG_STATS_STRUCT_SIZE;
        return STATUS_BUFFER_TOO_SMALL;
    }
    out = (PIWAN_NT_AGG_SNAPSHOT)Irp->AssociatedIrp.SystemBuffer;
    if (out == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = IwanNtControlBegin(&transport);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlZeroMemory(out, sizeof(*out));
    IwanNtTransportGetAggStats(transport, out);

    IwanNtControlEnd();
    Irp->IoStatus.Information = (ULONG_PTR)sizeof(*out);
    return STATUS_SUCCESS;
}

static NTSTATUS
IwanNtControlDispatchDeviceControl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack
    )
{
    switch (Stack->Parameters.DeviceIoControl.IoControlCode) {
    case IWAN_NT_IOCTL_SET_SESSION:
        return IwanNtControlSetSession(Irp, Stack);
    case IWAN_NT_IOCTL_CLEAR_SESSION:
        return IwanNtControlClearSession(Irp, Stack);
    case IWAN_NT_IOCTL_SET_PEER:
        return IwanNtControlSetPeer(Irp, Stack);
    case IWAN_NT_IOCTL_SEND_CONTROL:
        return IwanNtControlSendControlFrame(Irp, Stack);
    case IWAN_NT_IOCTL_READ_CONTROL:
        return IwanNtControlReadControlFrame(Irp, Stack);
    case IWAN_NT_IOCTL_GET_LOCAL:
        return IwanNtControlGetLocal(Irp, Stack);
    case IWAN_NT_IOCTL_GET_STATS:
        return IwanNtControlGetStats(Irp, Stack);
    case IWAN_NT_IOCTL_GET_LEASE:
        return IwanNtControlGetLease(Irp, Stack);
    case IWAN_NT_IOCTL_START_PEER:
        return IwanNtControlStartPeer(Irp, Stack);
    case IWAN_NT_IOCTL_SET_PREFIXES:
        return IwanNtControlSetPrefixes(Irp, Stack);
    case IWAN_NT_IOCTL_STOP_PEER:
        return IwanNtControlStopPeer(Irp, Stack);
    case IWAN_NT_IOCTL_SET_AGG_ROUTE:
        return IwanNtControlSetAggRoute(Irp, Stack);
    case IWAN_NT_IOCTL_GET_AGG_STATS:
        return IwanNtControlGetAggStats(Irp, Stack);
    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

static NTSTATUS
IwanNtControlDispatch(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp
    )
{
    PIO_STACK_LOCATION stack;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (Irp == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    stack = IoGetCurrentIrpStackLocation(Irp);
    if (stack == NULL) {
        status = STATUS_INVALID_PARAMETER;
    } else {
        switch (stack->MajorFunction) {
        case IRP_MJ_CREATE:
        case IRP_MJ_CLOSE:
        case IRP_MJ_CLEANUP:
            status = STATUS_SUCCESS;
            break;
        case IRP_MJ_DEVICE_CONTROL:
            status = IwanNtControlDispatchDeviceControl(Irp, stack);
            break;
        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
    }

    /*
     * Buffered I/O: the I/O manager owns the system buffer and completes the
     * IRP here with the byte count the handler left in IoStatus.Information.
     */
    Irp->IoStatus.Status = status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);

    return status;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtControlRegister(
    _In_ NDIS_HANDLE MiniportDriverHandle
    )
{
    NDIS_DEVICE_OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING deviceName;
    UNICODE_STRING symbolicName;
    UNICODE_STRING sddl;
    NTSTATUS status;
    ULONG index;

    PAGED_CODE();

    if (MiniportDriverHandle == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (g_Control.Registered != FALSE) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    RtlZeroMemory(&g_Control, sizeof(g_Control));
    KeInitializeSpinLock(&g_Control.AdapterLock);
    ExInitializeRundownProtection(&g_Control.AdapterRundown);
    g_Control.RundownCompleted = FALSE;

    for (index = 0; index <= IRP_MJ_MAXIMUM_FUNCTION; index++) {
        g_MajorFunctions[index] = NULL;
    }
    g_MajorFunctions[IRP_MJ_CREATE] = IwanNtControlDispatch;
    g_MajorFunctions[IRP_MJ_CLOSE] = IwanNtControlDispatch;
    g_MajorFunctions[IRP_MJ_CLEANUP] = IwanNtControlDispatch;
    g_MajorFunctions[IRP_MJ_DEVICE_CONTROL] = IwanNtControlDispatch;

    NdisInitUnicodeString(&deviceName, IWAN_NT_DEVICE_NAME);
    NdisInitUnicodeString(&symbolicName, IWAN_NT_SYMBOLIC_NAME);
    /*
     * Admin and SYSTEM only. The tunnel carries the user's credentials, so a
     * standard user must not be able to read control frames or install a
     * session.
     */
    NdisInitUnicodeString(&sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

    RtlZeroMemory(&attributes, sizeof(attributes));
    attributes.Header.Type = NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES;
    attributes.Header.Revision = NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    attributes.Header.Size = NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    attributes.DeviceName = &deviceName;
    attributes.SymbolicName = &symbolicName;
    attributes.MajorFunctions = g_MajorFunctions;
    attributes.ExtensionSize = 0;
    attributes.DefaultSDDLString = &sddl;
    attributes.DeviceClassGuid = NULL;

    /*
     * The first argument is the miniport driver handle from
     * NdisMRegisterMiniportDriver, not the DRIVER_OBJECT. NDIS dereferences it
     * as its own wrapper and a driver object faults with a near-null write.
     */
    status = NdisRegisterDeviceEx(
        MiniportDriverHandle, &attributes, &g_Control.DeviceObject,
        &g_Control.DeviceHandle);
    if (!NT_SUCCESS(status)) {
        g_Control.DeviceObject = NULL;
        g_Control.DeviceHandle = NULL;
        return status;
    }

    g_Control.Registered = TRUE;
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtControlDeregister(
    VOID
    )
{
    PAGED_CODE();

    if (g_Control.Registered == FALSE) {
        return;
    }

    /*
     * Withdraw the adapter first: once the device is gone, an in-flight
     * request could otherwise still be holding a transport that Halt already
     * finalized.
     */
    IwanNtControlDetachAdapter(NULL);

    /* Drain the rundown even when no adapter was published this cycle. */
    if (g_Control.RundownCompleted == FALSE) {
        ExWaitForRundownProtectionRelease(&g_Control.AdapterRundown);
        ExRundownCompleted(&g_Control.AdapterRundown);
        g_Control.RundownCompleted = TRUE;
    }

    if (g_Control.DeviceHandle != NULL) {
        NdisDeregisterDeviceEx(g_Control.DeviceHandle);
    }

    g_Control.DeviceHandle = NULL;
    g_Control.DeviceObject = NULL;
    g_Control.Registered = FALSE;
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtControlAttachAdapter(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_opt_ const IWAN_NT_CONTROL_COUNTER_SOURCE *Source
    )
{
    KIRQL oldIrql;

    PAGED_CODE();

    if (Transport == NULL) {
        return;
    }

    if (g_Control.RundownCompleted != FALSE) {
        ExReInitializeRundownProtection(&g_Control.AdapterRundown);
        g_Control.RundownCompleted = FALSE;
    }

    KeAcquireSpinLock(&g_Control.AdapterLock, &oldIrql);
    g_Control.Transport = Transport;
    if (Source != NULL) {
        g_Control.Source = *Source;
    } else {
        RtlZeroMemory(&g_Control.Source, sizeof(g_Control.Source));
    }
    g_Control.AdapterAttached = TRUE;
    KeReleaseSpinLock(&g_Control.AdapterLock, oldIrql);
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtControlDetachAdapter(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    )
{
    KIRQL oldIrql;
    BOOLEAN attached;

    PAGED_CODE();

    KeAcquireSpinLock(&g_Control.AdapterLock, &oldIrql);
    attached = g_Control.AdapterAttached;
    if (attached != FALSE &&
        (Transport == NULL || g_Control.Transport == Transport)) {
        g_Control.Transport = NULL;
        RtlZeroMemory(&g_Control.Source, sizeof(g_Control.Source));
        g_Control.AdapterAttached = FALSE;
    } else {
        attached = FALSE;
    }
    KeReleaseSpinLock(&g_Control.AdapterLock, oldIrql);

    if (attached == FALSE) {
        return;
    }

    /*
     * Wait for every request that already holds a reference. After the wait
     * no new reference can be acquired, so the caller may free the transport.
     */
    ExWaitForRundownProtectionRelease(&g_Control.AdapterRundown);
    ExRundownCompleted(&g_Control.AdapterRundown);
    g_Control.RundownCompleted = TRUE;
}
