/*
 * Root-free data-path test for the lwIP bridge.
 *
 * The 19-case socks_handshake suite only ever exercises the CONNECT
 * lifecycle (the harness never drains the tx queue, so no connection is
 * established). This harness exercises the real data plane: a minimal
 * in-process "fake TCP peer" terminates the bridge's connection and echoes
 * every uploaded segment back, while the bridge uploads a known pattern via
 * ns_send (the same copy/short-write path socks_flow.c uses)
 * and drains ns_conn(idx)->rxq to verify the echo byte-for-byte.
 *
 * Inner topology: client 198.18.0.2 -> peer 198.18.0.1:12345, plaintext
 * (zeroed outer header, no XOR), MTU 1500.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "ipv4.h"
#include "protocol.h"
#include "socks_internal.h"
#include "util.h"
#include "lwip/tcp.h"
#include "lwip/netif.h"
#include "lwip/priv/tcp_priv.h"

#define CLIENT_IP   0xC6120002u   /* 198.18.0.2 */
#define SERVER_IP   0xC6120001u   /* 198.18.0.1 */
#define SERVER_PORT 12345
#define CLIENT_PORT 40000
#define PATTERN_LEN (44 * 1460)   /* 44 full-MSS segments = 22 reorder pairs */
/* P2-18: upper bound for IWAN_TEST_BENCH_BYTES. The in-process echo is
 * single-event-loop bound and the deadline already scales with the size
 * (g_total/50000 ms below), so anything past 4 GiB is a typo rather than a
 * fixture run; it is rejected instead of being handed to malloc(). The cap
 * is clamped to SIZE_MAX so the (size_t)n narrowing below stays exact on
 * 32-bit builds (mingw i686) too. */
#define MAX_BENCH_BYTES                                              \
    (((uint64_t)4u << 30) < (uint64_t)SIZE_MAX ? ((uint64_t)4u << 30) \
                                               : (uint64_t)SIZE_MAX)

/* IPv6 fake peer (IWAN_TEST_IPV6=1): the client's inner v6 is derived
 * from CLIENT_IP (fd00::/96 + v4, see protocol.h); the peer is a
 * plain off-link address. */
static const uint8_t PEER_IP6[16] = {
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1  /* 2001:db8::1 */
};

static int g_conn = -1;
/* Optional rootless carrier fixture for the production VPN receive path. */
static int g_vpn_rx = -1, g_vpn_peer = -1;
static SocksConfig g_vpn_cfg = {.inner_ip = CLIENT_IP, .mtu = 1500,
                                .sid = 5, .token = 123};
static bool g_vpn_error;

static bool open_vpn_fixture(void)
{
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof addr;
    struct timeval timeout = {.tv_sec = 1};
    g_vpn_peer = port_socket(AF_INET, SOCK_DGRAM, 0);
    g_vpn_rx = port_socket(AF_INET, SOCK_DGRAM, 0);
    return g_vpn_rx >= 0 && g_vpn_peer >= 0 &&
           port_bind(g_vpn_peer, (struct sockaddr *)&addr, sizeof addr) == 0 &&
           getsockname(PORT_FD_ARG(g_vpn_peer), (struct sockaddr *)&addr, &len) == 0 &&
           port_connect(g_vpn_rx, (struct sockaddr *)&addr, sizeof addr) == 0 &&
           getsockname(PORT_FD_ARG(g_vpn_rx), (struct sockaddr *)&addr, &len) == 0 &&
           port_connect(g_vpn_peer, (struct sockaddr *)&addr, sizeof addr) == 0 &&
           port_setsockopt(g_vpn_rx, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) == 0 &&
           port_set_nonblock(g_vpn_rx, true) == 0;
}

static void close_vpn_fixture(void)
{
    if (g_vpn_peer >= 0) port_close(g_vpn_peer);
    if (g_vpn_rx >= 0) port_close(g_vpn_rx);
    g_vpn_peer = g_vpn_rx = -1;
}


/* ---- fake peer state ---- */
static uint32_t g_client_seq;    /* next seq expected from the client */
static uint32_t g_server_seq;    /* next seq we (the peer) send */
static uint16_t g_client_lport;
static int g_established;
static int g_reorder;            /* IWAN_TEST_REORDER: swap adjacent echoes */
static int g_drop_once;          /* IWAN_TEST_DROP_ONCE: drop until retransmit */
static uint32_t g_drop_seq;      /* seq of the first (dropped) data segment */
static int g_drop_seen;
static size_t g_total;           /* echo size (PATTERN_LEN, or bench override) */
static int g_bench;              /* IWAN_TEST_BENCH_BYTES: skip verify, time */
static int g_ipv6;               /* IWAN_TEST_IPV6: v6 inner packets */
static uint8_t g_client_ip6[16]; /* fd00::/96 + CLIENT_IP */
/* pending echo (for out-of-order injection) */
static uint8_t g_pending[1500];
static size_t g_pending_len;
static uint32_t g_pending_seq;
static uint32_t g_pending_ack;
static int g_has_pending;

/* build a plain inner IPv4+TCP packet; returns total length. mss_opt != 0
 * adds a 4-byte MSS option, wscale != 0 adds a 4-byte WSCALE+NOP option
 * (both required in SYN+ACK: lwIP starts at the RFC 879 INITIAL_MSS of 536
 * and only raises it from the peer's MSS option, and only advertises its
 * full 256KB window once the peer echoes WSCALE). */
static size_t peer_build(uint8_t *out, uint32_t sip, uint32_t dip,
                         uint16_t sport, uint16_t dport, uint32_t seq,
                         uint32_t ack, uint8_t flags,
                         const uint8_t *payload, size_t paylen,
                         uint16_t mss_opt, uint8_t wscale)
{
    size_t optlen = (mss_opt ? 4u : 0u) + (wscale ? 4u : 0u);
    size_t thlen = 20 + optlen;
    size_t tot = 20 + thlen + paylen;
    memset(out, 0, 20);
    out[0] = 0x45;
    out[2] = (uint8_t)(tot >> 8);
    out[3] = (uint8_t)tot;
    out[8] = 64;                 /* TTL */
    out[9] = 6;                  /* TCP */
    u32_ip4(sip, out + 12);
    u32_ip4(dip, out + 16);
    uint16_t ipc = ip_csum_fold(ip_csum_accum(0, out, 20));
    out[10] = (uint8_t)(ipc >> 8);
    out[11] = (uint8_t)ipc;

    uint8_t *t = out + 20;
    memset(t, 0, (size_t)thlen); /* zero TCP header incl. checksum field */
    t[0] = (uint8_t)(sport >> 8); t[1] = (uint8_t)sport;
    t[2] = (uint8_t)(dport >> 8); t[3] = (uint8_t)dport;
    t[4] = (uint8_t)(seq >> 24); t[5] = (uint8_t)(seq >> 16);
    t[6] = (uint8_t)(seq >> 8);  t[7] = (uint8_t)seq;
    t[8] = (uint8_t)(ack >> 24); t[9] = (uint8_t)(ack >> 16);
    t[10] = (uint8_t)(ack >> 8); t[11] = (uint8_t)ack;
    t[12] = (uint8_t)((thlen / 4) << 4);  /* data offset */
    t[13] = flags;
    t[14] = 0xff; t[15] = 0xff;  /* window 65535 */
    if (mss_opt) {
        t[20] = 2;               /* kind = MSS */
        t[21] = 4;
        t[22] = (uint8_t)(mss_opt >> 8);
        t[23] = (uint8_t)mss_opt;
    }
    if (wscale) {
        size_t o = mss_opt ? 24 : 20;
        t[o] = 3;                /* kind = WSCALE */
        t[o + 1] = 3;
        t[o + 2] = wscale;
        t[o + 3] = 1;            /* NOP pad */
    }
    if (payload && paylen)
        memcpy(t + thlen, payload, paylen);
    uint16_t tc = ip_tcp_csum(sip, dip, t, thlen + paylen);
    t[16] = (uint8_t)(tc >> 8);
    t[17] = (uint8_t)tc;
    return tot;
}

/* build a plain inner IPv6+TCP packet; returns total length. Same
 * MSS/WSCALE option handling as the v4 builder. */
static size_t peer_build6(uint8_t *out, const uint8_t sip[16],
                          const uint8_t dip[16], uint16_t sport,
                          uint16_t dport, uint32_t seq, uint32_t ack,
                          uint8_t flags, const uint8_t *payload,
                          size_t paylen, uint16_t mss_opt, uint8_t wscale)
{
    size_t optlen = (mss_opt ? 4u : 0u) + (wscale ? 4u : 0u);
    size_t thlen = 20 + optlen;
    size_t tot = 40 + thlen + paylen;
    memset(out, 0, 40);
    out[0] = 0x60;               /* version 6, no traffic class/flow */
    out[4] = (uint8_t)((thlen + paylen) >> 8);   /* payload length */
    out[5] = (uint8_t)(thlen + paylen);
    out[6] = 6;                  /* next header: TCP */
    out[7] = 64;                 /* hop limit */
    memcpy(out + 8, sip, 16);
    memcpy(out + 24, dip, 16);

    uint8_t *t = out + 40;
    memset(t, 0, (size_t)thlen); /* zero TCP header incl. checksum field */
    t[0] = (uint8_t)(sport >> 8); t[1] = (uint8_t)sport;
    t[2] = (uint8_t)(dport >> 8); t[3] = (uint8_t)dport;
    t[4] = (uint8_t)(seq >> 24); t[5] = (uint8_t)(seq >> 16);
    t[6] = (uint8_t)(seq >> 8);  t[7] = (uint8_t)seq;
    t[8] = (uint8_t)(ack >> 24); t[9] = (uint8_t)(ack >> 16);
    t[10] = (uint8_t)(ack >> 8); t[11] = (uint8_t)ack;
    t[12] = (uint8_t)((thlen / 4) << 4);  /* data offset */
    t[13] = flags;
    t[14] = 0xff; t[15] = 0xff;  /* window 65535 */
    if (mss_opt) {
        t[20] = 2;               /* kind = MSS */
        t[21] = 4;
        t[22] = (uint8_t)(mss_opt >> 8);
        t[23] = (uint8_t)mss_opt;
    }
    if (wscale) {
        size_t o = mss_opt ? 24 : 20;
        t[o] = 3;                /* kind = WSCALE */
        t[o + 1] = 3;
        t[o + 2] = wscale;
        t[o + 3] = 1;            /* NOP pad */
    }
    if (payload && paylen)
        memcpy(t + thlen, payload, paylen);
    uint16_t tc = ip6_tcp_csum(sip, dip, t, thlen + paylen);
    t[16] = (uint8_t)(tc >> 8);
    t[17] = (uint8_t)tc;
    return tot;
}

static void peer_reply(uint32_t seq, uint32_t ack, uint8_t flags,
                       const uint8_t *payload, size_t paylen, uint16_t mss_opt,
                       uint8_t wscale)
{
    uint8_t out[2048];
    size_t n;
    if (g_ipv6) {
        n = peer_build6(out, PEER_IP6, g_client_ip6, SERVER_PORT,
                        g_client_lport, seq, ack, flags, payload, paylen,
                        mss_opt, wscale);
    } else {
        n = peer_build(out, SERVER_IP, CLIENT_IP, SERVER_PORT,
                       g_client_lport, seq, ack, flags, payload, paylen,
                       mss_opt, wscale);
    }
    if (g_vpn_rx >= 0) {
        /* Test the actual carrier's read/validation/dispatch, not merely
         * the bridge. Each synthetic reply stays inside loopback. */
        uint8_t frame[2048 + 8];
        pkt_hdr(PT_DATA, 0, g_vpn_cfg.sid, g_vpn_cfg.token, frame);
        memcpy(frame + 8, out, n);
        struct pollfd poll = {.fd = PORT_FD_ARG(g_vpn_rx), .events = POLLIN};
        if (g_vpn_error ||
            port_send(g_vpn_peer, frame, n + 8, 0) != (ssize_t)(n + 8) ||
            port_poll(&poll, 1, 1000) <= 0 ||
            receive_vpn(g_vpn_rx, &g_vpn_cfg) != 0 ||
            g_vpn_cfg.session_lost)
            g_vpn_error = true;
    } else {
        ns_rx_packet(&g_ns, out, n);
    }
}

/* consume one inner IP packet from the bridge's tx queue */
static void peer_feed(const uint8_t *pkt, size_t n)
{
    const uint8_t *t;
    size_t ihl, thlen;

    if (n < 40)
        return;
    if ((pkt[0] >> 4) == 6) {
        if (pkt[6] != 6)         /* next header must be TCP */
            return;
        ihl = 40;
        t = pkt + 40;
    } else {
        ihl = (size_t)(pkt[0] & 0x0f) * 4;
        t = pkt + ihl;
    }
    thlen = (size_t)(t[12] >> 4) * 4;
    uint16_t sport = (uint16_t)((t[0] << 8) | t[1]);
    uint32_t seq = ((uint32_t)t[4] << 24) | ((uint32_t)t[5] << 16) |
                   ((uint32_t)t[6] << 8) | t[7];
    uint8_t flags = t[13];
    size_t paylen = n - ihl - thlen;
    const uint8_t *payload = t + thlen;

    if (flags & 0x02) {          /* SYN */
        g_client_lport = sport;
        g_client_seq = seq + 1;
        g_server_seq = 0x12345678u + 1;
        g_established = 1;
        peer_reply(0x12345678u, g_client_seq, 0x12 /* SYN|ACK */, NULL, 0,
                   1460, 4);
        return;
    }

    uint32_t data_end = seq + (uint32_t)paylen;

    /* process payload first: a FIN may be piggybacked with the last data */
    if (paylen > 0) {
        g_client_seq = data_end;
        if (g_drop_once && !g_drop_seen) {
            /* drop the first data segment and everything after it: the
             * client's lwIP gets no cumulative ACK, so its RTO fires and it
             * retransmits the oldest segment (same seq). On that retransmit
             * the peer resumes echoing and the stream recovers. */
            g_drop_seen = 1;
            g_drop_seq = seq;
        } else if (g_drop_once && seq == g_drop_seq) {
            /* retransmission of the dropped segment: echo it, resume normal */
            g_drop_once = 0;
            peer_reply(g_server_seq, g_client_seq, 0x18 /* PSH|ACK */,
                       payload, paylen, 0, 0);
            g_server_seq += (uint32_t)paylen;
        } else if (g_drop_once) {
            /* still dropping subsequent new segments: no echo, no ACK */
        } else if (g_reorder) {
            /* swap adjacent pairs: send segment N+1 before segment N, so the
             * client's lwIP must queue the OOS segment and reassemble. */
            if (!g_has_pending) {
                g_pending_seq = g_server_seq;
                g_pending_ack = g_client_seq;
                g_pending_len = paylen;
                memcpy(g_pending, payload, paylen);
                g_has_pending = 1;
                g_server_seq += (uint32_t)paylen;
            } else {
                peer_reply(g_server_seq, g_client_seq, 0x18 /* PSH|ACK */,
                           payload, paylen, 0, 0);      /* current (N+1) */
                peer_reply(g_pending_seq, g_pending_ack, 0x18, g_pending,
                           g_pending_len, 0, 0);        /* pending (N) */
                g_server_seq += (uint32_t)paylen;
                g_has_pending = 0;
            }
        } else {
            peer_reply(g_server_seq, g_client_seq, 0x18 /* PSH|ACK */,
                       payload, paylen, 0, 0);
            g_server_seq += (uint32_t)paylen;
        }
    }

    if (flags & 0x01) {          /* FIN */
        if (g_has_pending) {      /* odd number of segments: flush the last */
            peer_reply(g_pending_seq, g_pending_ack, 0x18 /* PSH|ACK */,
                       g_pending, g_pending_len, 0, 0);
            g_has_pending = 0;
        }
        g_client_seq = data_end + 1;
        peer_reply(g_server_seq, g_client_seq, 0x11 /* FIN|ACK */, NULL, 0,
                   0, 0);
        g_server_seq++;
    }
}

/* The normal fixture below tests the bridge in isolation. --socket also
 * drives the production flow reader over a real TCP socket (including
 * Winsock); the fake peer and all socket traffic stay on this machine. */
static int loopback_pair(int *client, int *server)
{
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t alen = sizeof a;
    int listener = port_socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0)
        return -1;
    int ok = port_bind(listener, (struct sockaddr *)&a, sizeof a) == 0 &&
             port_listen(listener, 1) == 0 &&
             getsockname(PORT_FD_ARG(listener), (struct sockaddr *)&a, &alen) == 0 &&
             (*client = port_socket(AF_INET, SOCK_STREAM, 0)) >= 0 &&
             port_connect(*client, (struct sockaddr *)&a, sizeof a) == 0 &&
             (*server = port_accept(listener, NULL, NULL)) >= 0 &&
             port_set_nonblock(*client, true) == 0 &&
             port_set_nonblock(*server, true) == 0;
    port_close(listener);
    return ok ? 0 : -1;
}

static int run_socket_case(const uint8_t *pattern)
{
    struct sockaddr_in peer = {0};
    int client = -1, server = -1, rc = 1;
    if (loopback_pair(&client, &server) < 0)
        goto out;
    g_flows = calloc(MAX_FLOWS, sizeof *g_flows);
    if (!g_flows)
        goto out;

    /* Leave the only live flow above two empty slots: a scan bounded by
     * the live COUNT instead of the last live INDEX will skip this flow. */
    Flow *low = flow_alloc(&peer);
    Flow *middle = flow_alloc(&peer);
    Flow *f = flow_alloc(&peer);
    if (!low || !middle || !f)
        goto out;
    low->fd = middle->fd = -1;
    flow_free(middle);
    flow_free(low);
    f->fd = server;
    server = -1;     /* owned by f */
    f->ns_idx = ns_flow_ref(g_conn);
    set_flow_state(f, ST_ESTABLISHED);

    /* Simulate bytes left over after CONNECT. Queue more than a send
     * window, then append different bytes via the socket and half-close. */
    size_t sent = g_total / 2 < 300001u ? g_total / 2 : 300001u;
    size_t received = 0;
    buf_put(&f->input, pattern, sent);
    bool shut = false;
    uint64_t start = now_ms();
    uint64_t deadline = start + 15000u + g_total / 50000u;
    while (now_ms() < deadline && !g_vpn_error) {
        const TxItem *it;
        while (!g_vpn_error && (it = ns_tx_peek(&g_ns)) != NULL) {
            peer_feed(ns_tx_item_buf(it) + 8, ns_tx_item_len(it) - 8);
            ns_tx_pop(&g_ns);
        }
        ns_tx_kick(&g_ns);
        if (sent < g_total) {
            size_t left = g_total - sent;
            size_t take = left < NS_SEND_BATCH ? left : NS_SEND_BATCH;
            ssize_t n = port_send(client, pattern + sent, take, 0);
            if (n > 0)
                sent += (size_t)n;
            else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK &&
                                errno != EINTR))
                break;
        }
        if (!shut && sent == g_total) {
            if (port_shutdown(client, 1) < 0)     /* SHUT_WR / SD_SEND */
                break;
            shut = true;
        }
        TcpConn *c = ns_conn(&g_ns, g_conn);
        if (g_established)
            service_local_inputs(g_flows);
        if (c->rxq.len) {
            if (c->rxq.len > g_total - received ||
                memcmp(c->rxq.data, pattern + received, c->rxq.len) != 0)
                break;
            received += c->rxq.len;
            buf_clear(&c->rxq);
        }
        ns_tick(&g_ns, now_ms());
        if (!g_vpn_error && received == g_total && f->local_eof && c->state == NS_CLOSED) {
            rc = 0;
            break;
        }
    }
    fprintf(stderr, "socket upload: %zu/%zu echoed, local EOF %d\n",
            received, g_total, (int)f->local_eof);
    uint64_t elapsed = now_ms() - start;
    if (rc == 0 && elapsed > 0)
        printf("%s echo: %.1f MB/s (%zu verified bytes in %llu ms)\n",
               g_vpn_rx >= 0 ? "UDP fixture" : "socket", (double)received / (double)elapsed / 1000.0, received,
               (unsigned long long)elapsed);
    flow_free(f);
    if (g_flow_end != 0 || g_flow_len != 0)
        rc = 1;
out:
    free(g_flows);
    g_flows = NULL;
    if (server >= 0)
        port_close(server);
    if (client >= 0)
        port_close(client);
    return rc;
}

/* A fake peer has just established a real local flow. Verify the exact
 * success reply, including early inner data before the next output pass:
 * the normal drain must preserve reply-before-banner order. */
static int check_connect_reply(void)
{
    int client = -1, server = -1;
    int rc = 1;
    struct sockaddr_in peer = {0};
    port_socket_init();
    if (loopback_pair(&client, &server) < 0)
        goto out;
    g_flows = calloc(MAX_FLOWS, sizeof *g_flows);
    if (!g_flows)
        goto out;
    Flow *f = flow_alloc(&peer);
    if (!f)
        goto out;
    f->fd = server;
    server = -1;
    f->ns_idx = ns_flow_ref(g_conn);
    f->lport = CLIENT_PORT;
    f->target_af = g_ipv6 ? 6 : 4;
    f->http_mode = f->http_connect = getenv("IWAN_TEST_HTTP") != NULL;
    set_flow_state(f, ST_CONNECTING);

    const TxItem *it;
    while ((it = ns_tx_peek(&g_ns)) != NULL) {
        peer_feed(ns_tx_item_buf(it) + 8, ns_tx_item_len(it) - 8);
        ns_tx_pop(&g_ns);
    }

    static const uint8_t banner[] = "server banner";
    bool early = getenv("IWAN_TEST_BANNER") != NULL;
    if (early)
        peer_reply(g_server_seq, g_client_seq, 0x18, banner,
                   sizeof banner - 1, 0, 0);
    TcpConn *c = ns_conn(&g_ns, g_conn);
    if (!c || c->state != NS_ESTABLISHED ||
        c->rxq.len != (early ? sizeof banner - 1 : 0))
        goto free_flow;

    update_tcp_states();
    if (f->state != ST_ESTABLISHED || !f->reply_sent)
        goto free_flow;
    service_local_outputs();

    uint8_t expect[128], got[128];
    size_t want;
    if (f->http_mode) {
        static const char reply[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
        memcpy(expect, reply, sizeof reply - 1);
        want = sizeof reply - 1;
    } else if (g_ipv6) {
        expect[0] = 5; expect[1] = 0; expect[2] = 0; expect[3] = 4;
        ip6_derive_ula(CLIENT_IP, expect + 4);
        expect[20] = (uint8_t)(CLIENT_PORT >> 8);
        expect[21] = (uint8_t)CLIENT_PORT;
        want = 22;
    } else {
        expect[0] = 5; expect[1] = 0; expect[2] = 0; expect[3] = 1;
        u32_ip4(CLIENT_IP, expect + 4);
        expect[8] = (uint8_t)(CLIENT_PORT >> 8);
        expect[9] = (uint8_t)CLIENT_PORT;
        want = 10;
    }
    if (early) {
        memcpy(expect + want, banner, sizeof banner - 1);
        want += sizeof banner - 1;
    }
    size_t total = 0;
    uint64_t deadline = now_ms() + 1000u;
    while (total < want && now_ms() < deadline) {
        struct pollfd poll = {.fd = PORT_FD_ARG(client), .events = POLLIN};
        if (port_poll(&poll, 1, 50) <= 0)
            continue;
        ssize_t n = port_recv(client, got + total, want - total, 0);
        if (n > 0)
            total += (size_t)n;
        else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
            break;
    }
    if (total == want && memcmp(expect, got, want) == 0) {
        puts("PASS: exact CONNECT reply and early banner ordering");
        rc = 0;
    }
free_flow:
    flow_free(f);
out:
    free(g_flows);
    g_flows = NULL;
    if (server >= 0)
        port_close(server);
    if (client >= 0)
        port_close(client);
    return rc;
}

/* TIME_WAIT pcbs do not invoke bridge_err when lwIP frees them. Exercise
 * a stale reference when the pool entry is freed and then immediately
 * allocated for another slot, plus synchronous callback reclamation. */
#define LIFETIME_CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL PCB lifetime: %s\n", #cond); \
        return 1; \
    } \
} while (0)

static int check_lifetime(void)
{
    TcpConn *old = ns_conn(&g_ns, g_conn);
    LIFETIME_CHECK(old && old->pcb && old->pcb->state == TIME_WAIT);
    ns_flow_ref(g_conn);
    uintptr_t previous = (uintptr_t)old->pcb;
    tcp_abort(old->pcb);    /* TIME_WAIT: silently freed, no err callback */
    LIFETIME_CHECK(old->pcb);
    int next = ns_connect(&g_ns, CLIENT_PORT + 1u, SERVER_IP, SERVER_PORT);
    TcpConn *c = ns_conn(&g_ns, next);
    LIFETIME_CHECK(c && c->pcb && next != g_conn && old->pcb == NULL);
    /* Fixed-size pools normally recycle this address. Independently
     * exercise alias rejection on allocators that returned another one. */
    if (previous != (uintptr_t)c->pcb) {
        old->pcb = c->pcb;
        ns_tick(&g_ns, now_ms());
        LIFETIME_CHECK(old->pcb == NULL && c->pcb != NULL);
    }
    printf("silent TIME_WAIT release: pool address %s, stale slot cleared\n",
           previous == (uintptr_t)c->pcb ? "reused" : "changed");

    /* Also test the membership half of the predicate independent of
     * identity: tcp_new() without bind/connect produces an unlisted
     * pcb, a stand-in for unrecycled pool storage with an old arg. */
    struct tcp_pcb *unlisted = tcp_new();
    LIFETIME_CHECK(unlisted);
    tcp_arg(unlisted, old);
    old->pcb = unlisted;
    ns_tick(&g_ns, now_ms());
    LIFETIME_CHECK(old->pcb == NULL && tcp_close(unlisted) == ERR_OK);

    /* On an active pcb the err callback runs synchronously. Its slot
     * must remain protected until one tick and any flow unref. */
    ns_flow_ref(next);
    tcp_abort(c->pcb);
    LIFETIME_CHECK(c->pcb == NULL && c->reap_pending);
    int third = ns_connect(&g_ns, CLIENT_PORT + 2u, SERVER_IP, SERVER_PORT);
    LIFETIME_CHECK(third >= 0 && third != g_conn && third != next);
    ns_tick(&g_ns, now_ms());
    ns_flow_unref(g_conn);
    ns_flow_unref(next);
    int reused = ns_connect(&g_ns, CLIENT_PORT + 3u, SERVER_IP, SERVER_PORT);
    TcpConn *r = ns_conn(&g_ns, reused);
    LIFETIME_CHECK(reused == g_conn && r && r->pcb &&
                   r->pcb->callback_arg == r);
    ns_abort(&g_ns, third);
    ns_abort(&g_ns, reused);
    puts("PASS: callback, reference, and next-round slot reuse");
    return 0;
}

/* Hold the fast-retransmitted frame at the netif, exactly as a full
 * bridge queue can do. The next application write must not append fresh
 * bytes to this older segment while newer unacknowledged data exists. */
static err_t refuse4(struct netif *n, struct pbuf *p, const ip4_addr_t *a)
{
    (void)n; (void)p; (void)a;
    return ERR_MEM;
}
static err_t refuse6(struct netif *n, struct pbuf *p, const ip6_addr_t *a)
{
    (void)n; (void)p; (void)a;
    return ERR_MEM;
}

static int check_retransmit_gap(const uint8_t *pattern, bool adjacent)
{
    const TxItem *it;
    while ((it = ns_tx_peek(&g_ns)) != NULL) {
        peer_feed(ns_tx_item_buf(it) + 8, ns_tx_item_len(it) - 8);
        ns_tx_pop(&g_ns);
    }
    TcpConn *c = ns_conn(&g_ns, g_conn);
    if (!c || !c->pcb || c->state != NS_ESTABLISHED)
        goto fail;
    struct tcp_pcb *pcb = c->pcb;
    if (getenv("IWAN_TEST_SEQ_WRAP") != NULL) {
        /* Pure-memory boundary case: no data is queued after handshake.
         * Place this fixture's initial send sequence just before wrap. */
        uint32_t near_wrap = UINT32_MAX - 8u;
        pcb->snd_lbb = pcb->snd_nxt = pcb->lastack = pcb->snd_wl2 = near_wrap;
        pcb->rtseq = near_wrap;
        g_client_seq = near_wrap;
    }
    uint32_t base = pcb->snd_lbb;
    /* Establish the scaled window before producing duplicate ACKs. */
    peer_reply(g_server_seq, base, 0x10, NULL, 0, 0, 0);
    const size_t lens[] = {17, 100, 101, 102};
    size_t sent = 0;
    size_t count = adjacent ? 1u : sizeof lens / sizeof lens[0];
    for (size_t i = 0; i < count; i++) {
        if (ns_send(&g_ns, g_conn, pattern + sent, lens[i]) != lens[i])
            goto fail;
        sent += lens[i];
        /* No ACKs: all four segments remain unacknowledged. */
        while (ns_tx_peek(&g_ns)) ns_tx_pop(&g_ns);
    }
    if (pcb->unsent || !pcb->unacked ||
        (adjacent ? pcb->unacked->next != NULL : pcb->unacked->next == NULL) ||
        pcb->unacked->len != lens[0] ||
        pcb->snd_lbb != base + (uint32_t)sent)
        goto fail;
    /* Real duplicate ACK processing calls tcp_rexmit_fast -> tcp_output.
     * The first segment is short, and later data is still unacked. */
    netif_output_fn saved4 = g_ns.netif->output;
    netif_output_ip6_fn saved6 = g_ns.netif->output_ip6;
    g_ns.netif->output = refuse4;
    g_ns.netif->output_ip6 = refuse6;
    for (unsigned i = 0; i < 3; i++)
        peer_reply(g_server_seq, base, 0x10, NULL, 0, 0, 0);
    g_ns.netif->output = saved4;
    g_ns.netif->output_ip6 = saved6;
    if (!pcb->unsent || pcb->unsent->next ||
        (adjacent ? pcb->unacked != NULL : pcb->unacked == NULL) ||
        lwip_ntohl(pcb->unsent->tcphdr->seqno) != base ||
        pcb->unsent->len != lens[0] || !(pcb->flags & TF_NAGLEMEMERR)) {
        fprintf(stderr, "FAIL: did not reproduce fast retransmit blocked by netif (dupacks=%u)\n",
                (unsigned)pcb->dupacks);
        return 1;
    }
    const size_t extra = 23;
    if (ns_send(&g_ns, g_conn, pattern + sent, extra) != extra)
        goto fail;
    bool retransmitted = false, fresh = false, coalesced = false;
    while ((it = ns_tx_peek(&g_ns)) != NULL) {
        const uint8_t *ip = ns_tx_item_buf(it) + 8;
        size_t n = ns_tx_item_len(it) - 8;
        size_t ihl = (ip[0] >> 4) == 6 ? 40u : (size_t)(ip[0] & 15u) * 4u;
        if (n >= ihl + 20 &&
            ((ip[0] >> 4) == 6 ? ip[6] : ip[9]) == 6) {
            const uint8_t *tcp = ip + ihl;
            size_t hdr = (size_t)(tcp[12] >> 4) * 4;
            uint32_t seq = ((uint32_t)tcp[4] << 24) | ((uint32_t)tcp[5] << 16) |
                           ((uint32_t)tcp[6] << 8) | tcp[7];
            if (n > ihl + hdr) {
                size_t off = (uint32_t)(seq - base), len = n - ihl - hdr;
                if (off > sent + extra || len > sent + extra - off ||
                    memcmp(tcp + hdr, pattern + off, len) != 0) {
                    fprintf(stderr, "FAIL: retransmit payload at offset %zu length %zu is not its original stream bytes\n",
                            off, len);
                    return 1;
                }
                if (off == 0 && len >= lens[0]) retransmitted = true;
                if (off <= sent && off + len >= sent + extra) fresh = true;
                if (off == 0 && len == lens[0] + extra) coalesced = true;
            }
        }
        ns_tx_pop(&g_ns);
    }
    if (!retransmitted || !fresh || coalesced != adjacent)
        goto fail;
    ns_abort(&g_ns, g_conn);
    puts(adjacent ? "PASS: contiguous retransmit tail still coalesces new bytes"
                  : "PASS: blocked fast retransmit preserves sequence offsets for later writes");
    return 0;
fail:
    fprintf(stderr, "FAIL: retransmit-gap fixture setup/output unexpectedly incomplete\n");
    return 1;
}

int main(int argc, char **argv)
{
    bool vpn_case = argc == 2 && strcmp(argv[1], "--vpn-socket") == 0;
    bool socket_case = vpn_case || (argc == 2 && strcmp(argv[1], "--socket") == 0);
    bool lifetime = argc == 2 && strcmp(argv[1], "--lifetime") == 0;
    bool connect_reply = argc == 2 && strcmp(argv[1], "--connect-reply") == 0;
    bool retransmit_gap = argc == 2 && strcmp(argv[1], "--retransmit-gap") == 0;
    bool retransmit_adjacent = argc == 2 && strcmp(argv[1], "--retransmit-adjacent") == 0;
    if (argc != 1 && !socket_case && !lifetime && !connect_reply &&
        !retransmit_gap && !retransmit_adjacent) {
        fprintf(stderr, "usage: %s [--socket|--vpn-socket|--lifetime|--connect-reply|--retransmit-gap|--retransmit-adjacent]\n", argv[0]);
        return 2;
    }
    g_reorder = getenv("IWAN_TEST_REORDER") != NULL;
    g_drop_once = getenv("IWAN_TEST_DROP_ONCE") != NULL;
    g_ipv6 = getenv("IWAN_TEST_IPV6") != NULL;
    g_total = PATTERN_LEN;
    {
        /* P2-18: strict whole-string parse with an explicit upper bound
         * (env_scan_u64, util.h) instead of strtoull(), which accepted
         * " 64240"/"+64240"/trailing garbage and turned an overflowing
         * value into an unbounded malloc(). Unset and set-but-empty still
         * take the default silently. */
        const char *b = getenv("IWAN_TEST_BENCH_BYTES");
        uint64_t n = 0;
        if (b && b[0]) {
            if (env_scan_u64(b, MAX_BENCH_BYTES, &n) == PARSE_UINT_OK &&
                n >= (uint64_t)PATTERN_LEN) {
                g_total = (size_t)n;
                g_bench = 1;
            } else {
                fprintf(stderr,
                        "warning: invalid IWAN_TEST_BENCH_BYTES '%s' "
                        "(%llu..%llu); ignoring\n",
                        b, (unsigned long long)PATTERN_LEN,
                        (unsigned long long)MAX_BENCH_BYTES);
            }
        }
    }

    if (lifetime || connect_reply || retransmit_gap || retransmit_adjacent) {
        g_total = PATTERN_LEN;
        g_bench = 0;
    }
    if (socket_case) {
        if (!g_bench || vpn_case)
            g_total = 2u * 1024u * 1024u + 173u;
        g_bench = 0;       /* never skip a byte check for this regression */
    }

    uint8_t *pattern = malloc(g_total);
    if (pattern == NULL) {
        fprintf(stderr, "FAIL: malloc(%llu)\n", (unsigned long long)g_total);
        return 1;
    }
    /* A repeated 256-byte pattern cannot catch many dropped/duplicated
     * intervals. Use a reproducible stream, not a timing-dependent seed. */
    uint32_t state = 0x4357414eu;
    for (size_t i = 0; i < g_total; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        pattern[i] = (uint8_t)state;
    }

    if (!ns_init(&g_ns, CLIENT_IP, SERVER_IP, 1500)) {
        free(pattern);
        return 1;
    }
    ns_set_outer(&g_ns, (const uint8_t[8]){0}, (const uint8_t[8]){0});

    if (g_ipv6) {
        /* the client's inner v6 = fd00::/96 + CLIENT_IP (protocol.h) */
        ip6_derive_ula(CLIENT_IP, g_client_ip6);
        g_conn = ns_connect6(&g_ns, CLIENT_PORT, PEER_IP6, SERVER_PORT);
    } else {
        g_conn = ns_connect(&g_ns, CLIENT_PORT, SERVER_IP, SERVER_PORT);
    }
    if (g_conn < 0) {
        fprintf(stderr, "FAIL: ns_connect\n");
        free(pattern);
        return 1;
    }

    if (retransmit_gap || retransmit_adjacent) {
        int rc = check_retransmit_gap(pattern, retransmit_adjacent);
        free(pattern);
        return rc;
    }
    if (connect_reply) {
        int rc = check_connect_reply();
        free(pattern);
        return rc;
    }
    if (socket_case) {
        port_socket_init();
        int rc = (!vpn_case || open_vpn_fixture()) ? run_socket_case(pattern) : 1;
        if (vpn_case) {
            close_vpn_fixture();
            if (rc == 0)
                puts("PASS: prepared UDP carrier, byte-exact transfer and half-close");
        }
        free(pattern);
        return rc;
    }

    if (lifetime)
        ns_flow_ref(g_conn);
    size_t sent = 0, received = 0;
    int upload_done = 0, fin_sent = 0;
    uint64_t t0 = now_ms();
    /* scale the deadline with the payload: the in-process echo of hundreds
     * of MB is slow (single event loop), and a fixed 15s would abort it. */
    uint64_t deadline = now_ms() + 15000 + g_total / 50000;

    while (now_ms() < deadline) {
        /* 1. drain bridge tx -> fake peer */
        const TxItem *it;
        while ((it = ns_tx_peek(&g_ns)) != NULL) {
            const uint8_t *buf = ns_tx_item_buf(it);
            size_t len = ns_tx_item_len(it);
            peer_feed(buf + 8, len - 8);
            ns_tx_pop(&g_ns);
        }

        TcpConn *c = ns_conn(&g_ns, g_conn);
        int established = c && c->state == NS_ESTABLISHED;

        /* 2. Keep the original four-MSS fixture workload, but only count
         * what tcp_write actually accepted. */
        if (established && !upload_done) {
            size_t want = g_total - sent;
            if (want > 4 * 1460u)
                want = 4 * 1460u;
            sent += ns_send(&g_ns, g_conn, pattern + sent, want);
            if (sent >= g_total)
                upload_done = 1;
        }

        /* 3. drain rxq (downlink echo); verify in-order integrity (skipped in
         * bench mode, which only measures raw throughput) */
        if (c) {
            while (c->rxq.len > 0) {
                if (!g_bench &&
                    (received + c->rxq.len > g_total ||
                     memcmp(c->rxq.data, pattern + received, c->rxq.len) != 0)) {
                    size_t off = 0;
                    while (off < c->rxq.len &&
                           received + off < g_total &&
                           c->rxq.data[off] == pattern[received + off])
                        off++;
                    fprintf(stderr,
                            "FAIL: echo mismatch at offset %llu (rxq=%llu): "
                            "got %02x want %02x\n",
                            (unsigned long long)(received + off),
                            (unsigned long long)c->rxq.len,
                            off < c->rxq.len ? c->rxq.data[off] : 0,
                            received + off < g_total
                                ? pattern[received + off] : 0);
                    free(pattern);
                    return 1;
                }
                received += c->rxq.len;
                buf_clear(&c->rxq);
            }
        }

        /* 4. half-close once the upload is fully committed (mirrors the real
         * flow: the local client EOFs after writing; the FIN may race the
         * last echo segments still in flight, which the bridge must keep
         * receiving). */
        if (upload_done && !fin_sent) {
            ns_close(&g_ns, g_conn);
            fin_sent = 1;
        }

        /* 5. tick (drives tcp_recved reconciliation + lwIP timers) */
        ns_tick(&g_ns, now_ms());

        if (fin_sent && c && c->state == NS_CLOSED)
            break;
    }

    if (received != g_total) {
        fprintf(stderr, "FAIL: received %llu / %llu bytes (sent=%llu)\n",
                (unsigned long long)received, (unsigned long long)g_total,
                (unsigned long long)sent);
        free(pattern);
        return 1;
    }
    if (g_bench) {
        uint64_t dt = now_ms() - t0;
        double mbps = dt ? (double)received / (double)dt / 1000.0 : 0.0;
        printf("BENCH: %llu bytes in %llu ms = %.1f MB/s\n",
               (unsigned long long)received, (unsigned long long)dt, mbps);
    } else {
        printf("PASS: echoed %llu bytes\n", (unsigned long long)received);
    }
    free(pattern);
    return lifetime ? check_lifetime() : 0;
}
