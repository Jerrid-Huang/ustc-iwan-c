/* Rootless re-auth fault injection. Compile the production event-loop TU
 * with fd-setup fault injection and a sleep observer. All socket ownership,
 * cfg, queue, DNS and session-transition code uses the real implementation.
 * The companion bridge TU injects a failed netif_add. No authenticating
 * service, credentials or TUN device are involved. */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "common.h"
#include "util.h"

static int fail_nonblock_fd = -1;
static unsigned fail_setup_step, setup_calls, recv_calls, bad_recv_flags;
static int setup_listener = -1;
static bool observe_rx;

static int inject_nonblock(int fd, bool enabled)
{
    if (enabled && fail_setup_step) {
        if (++setup_calls == 1) setup_listener = fd;
        if (setup_calls == fail_setup_step) {
            errno = EIO;
            return -1;
        }
    }
    if (enabled && fd == fail_nonblock_fd) {
        errno = EIO;
        return -1;
    }
    return port_set_nonblock(fd, enabled);
}

static void observe_sleep(unsigned ms);

static int observe_recvmmsg(int fd, struct mmsghdr *msgs, unsigned count,
                            int flags, struct timespec *timeout)
{
    if (fail_setup_step) {
        /* A broken startup gate must fail the test, not block in receive. */
        ++recv_calls;
        atomic_store(&g_stop, true);
        errno = EIO;
        return -1;
    }
    if (observe_rx) {
        ++recv_calls;
#ifdef _WIN32
        if (flags != 0) ++bad_recv_flags;
#else
        if (flags != MSG_DONTWAIT) ++bad_recv_flags;
#endif
    }
    return port_recvmmsg(fd, msgs, count, flags, timeout);
}

#define port_recvmmsg observe_recvmmsg
#define port_set_nonblock inject_nonblock
#define port_sleep_ms observe_sleep
#include "../src/common/socks.c"
#undef port_sleep_ms
#undef port_set_nonblock
#undef port_recvmmsg

struct inject_reauth {
    int fd;
    int result;
    bool reassign;
};

void reauth_fail_next_stack(void);

static int fake_reauth(void *opaque, SocksConfig *cfg, int *out_fd)
{
    const struct inject_reauth *inj = opaque;
    cfg->sid = 22;
    cfg->token = 222;
    cfg->encryption = 1;
    memset(cfg->xor_key, 0x22, sizeof cfg->xor_key);
    snprintf(cfg->dns, sizeof cfg->dns, "127.0.0.2");
    if (inj->reassign) {
        cfg->inner_ip = 0xc6120102u;
        cfg->gateway = 0xc6120101u;
        cfg->mtu = 1360;
        cfg->sid = 33;
        cfg->token = 333;
        cfg->encryption = 0;
        memset(cfg->xor_key, 0x33, sizeof cfg->xor_key);
        snprintf(cfg->dns, sizeof cfg->dns, "127.0.0.3");
    }
    if (inj->result != 0)
        return inj->result;
    *out_fd = inj->fd;
    return 0;
}

static bool valid_fd(int fd)
{
    int type;
    socklen_t len = sizeof type;
    return port_getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0;
}

static unsigned failures;
#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); ++failures; } \
    else { printf("PASS: %s\n", msg); } \
} while (0)

static bool same_session(const SocksConfig *cfg, const SocksConfig *old)
{
    return cfg->sid == old->sid && cfg->token == old->token &&
           cfg->encryption == old->encryption && cfg->inner_ip == old->inner_ip &&
           cfg->gateway == old->gateway && cfg->mtu == old->mtu &&
           memcmp(cfg->xor_key, old->xor_key, sizeof cfg->xor_key) == 0 &&
           memcmp(cfg->dns, old->dns, sizeof cfg->dns) == 0;
}

/* Check the actual receiver on an already prepared session socket.
 * Three signed synthetic ECHO requests exercise real batch receive and
 * dispatch; test both pool and exhausted-pool copy drain, with bounded
 * timeouts if the underlying fd accidentally remains blocking. */
static bool check_prepared_rx(int fd, SocksConfig *cfg, bool copy)
{
    int peer = port_socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof addr;
    struct timeval timeout = {.tv_sec = 1};
    void *held[512];
    int held_count = 0;
    uint64_t previous_rx = cfg->last_rx;
    bool previous_lost = cfg->session_lost;
    buf_t request, reply;
    buf_init(&request);
    buf_init(&reply);
    bool ok = false;

    if (peer < 0 ||
        port_bind(peer, (struct sockaddr *)&addr, sizeof addr) != 0 ||
        getsockname(PORT_FD_ARG(peer), (struct sockaddr *)&addr, &len) != 0 ||
        port_connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0 ||
        getsockname(PORT_FD_ARG(fd), (struct sockaddr *)&addr, &len) != 0 ||
        port_connect(peer, (struct sockaddr *)&addr, sizeof addr) != 0 ||
        port_set_nonblock(peer, true) != 0 ||
        port_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) != 0)
        goto out;

    if (copy) {
        held_count = ns_rx_buf_acquire(held, 512);
        if (held_count == 0 || held_count == 512)
            goto out;
    }
    recv_calls = bad_recv_flags = 0;
    observe_rx = true;
    cfg->last_rx = 1;
    cfg->session_lost = false;
    if (receive_vpn(fd, cfg) != 0 || cfg->last_rx != 1 || cfg->session_lost ||
        recv_calls == 0)
        goto out;
    ctrl_hdr(&request, PT_ECHO_REQ, cfg->encryption, cfg->sid, cfg->token);
    ctrl_hdr(&reply, PT_ECHO_RES, cfg->encryption, cfg->sid, cfg->token);
    for (unsigned i = 0; i < 3; ++i)
        if (port_send(peer, request.data, request.len, 0) != (ssize_t)request.len)
            goto out;

    unsigned received = 0;
    uint64_t deadline = now_ms() + 1000;
    while (received < 3 && now_ms() < deadline) {
        struct pollfd p = {.fd = PORT_FD_ARG(fd), .events = POLLIN};
        if (port_poll(&p, 1, 20) < 0 || receive_vpn(fd, cfg) != 0 || cfg->session_lost)
            goto out;
        for (;;) {
            uint8_t got[64];
            ssize_t n = port_recv(peer, got, sizeof got, 0);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                break;
            if (n != (ssize_t)reply.len || memcmp(got, reply.data, reply.len) != 0)
                goto out;
            ++received;
        }
    }
    ok = received == 3 && cfg->last_rx != 1 && recv_calls > 1 &&
         receive_vpn(fd, cfg) == 0 && !cfg->session_lost && bad_recv_flags == 0;
out:
    observe_rx = false;
    cfg->last_rx = previous_rx;
    cfg->session_lost = previous_lost;
    for (int i = 0; i < held_count; ++i)
        ns_rx_buf_release(held[i]);
    buf_free(&request);
    buf_free(&reply);
    if (peer >= 0) port_close(peer);
    return ok;
}

/* Listener and session nonblock failures must abort before any receive.
 * The socket owner still closes both handles on either early return. */
static bool check_startup_nonblock_failure(unsigned step)
{
    int fd = port_socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    SocksConfig cfg = {0};
    cfg.listen_addr.sin_family = AF_INET;
    cfg.listen_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    cfg.listen_str = "127.0.0.1:0";
    cfg.inner_ip = 0xc6120002u;
    cfg.gateway = 0xc6120001u;
    cfg.mtu = 1380;
    setup_calls = recv_calls = 0;
    setup_listener = -1;
    fail_setup_step = step;
    atomic_store(&g_user_stop, false);
    atomic_store(&g_stop, false);
    int rc = run_socks(fd, &cfg);
    fail_setup_step = 0;
    bool ok = rc == -1 && setup_calls == step && recv_calls == 0 &&
              setup_listener >= 0 && !valid_fd(setup_listener) && !valid_fd(fd);
    if (valid_fd(fd)) port_close(fd);
    if (setup_listener >= 0 && valid_fd(setup_listener)) port_close(setup_listener);
    g_socks_cfg = NULL;
    return ok;
}

/* Drive the actual listener/event loop through a failed rebuild. Use the
 * real retry clock and real bounded sleeps, not a mocked deadline. Stop
 * once after recovery and once during the invalid-stack backoff. */
struct loop_case {
    SocksConfig *live;
    SocksConfig initial;
    int original;
    int rejected;
    int replacement;
    unsigned attempts;
    unsigned waits;
    uint64_t due;
    bool stop_during_wait;
    bool bad_wait;
};

static struct loop_case *observing;

static void observe_sleep(unsigned ms)
{
    struct loop_case *c = observing;
    if (c && g_ns.netif == NULL) {
        if (c->waits == 0)
            c->due = c->live->reauth_at;
        ++c->waits;
        if (c->waits > 200) {
            c->bad_wait = true;
            on_sig(0);
            return;
        }
        if (ms == 0 || ms > 100 || c->attempts != 1 ||
            !valid_fd(c->original) || valid_fd(c->rejected) ||
            !same_session(c->live, &c->initial) || c->due == 0)
            c->bad_wait = true;
        if (c->stop_during_wait) {
            on_sig(0);
            return;
        }
    }
    port_sleep_ms(ms);
}

static int loop_reauth(void *opaque, SocksConfig *cfg, int *out_fd)
{
    struct loop_case *c = opaque;
    ++c->attempts;
    struct inject_reauth inj = { .reassign = true };
    if (c->attempts == 1) {
        reauth_fail_next_stack();
        inj.fd = c->rejected;
    } else {
        CHECK(c->attempts == 2 && !c->stop_during_wait &&
              c->waits > 0 && now_ms() >= c->due && g_ns.netif == NULL,
              "event loop waits until its real retry deadline");
        /* A retry may get the original carrier back. Do not mistake
         * matching old config fields for a live stack. */
        inj.reassign = false;
        inj.fd = c->replacement;
        on_sig(0);
    }
    return fake_reauth(&inj, cfg, out_fd);
}

static bool run_loop_case(bool stop_during_wait)
{
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int peer = port_socket(AF_INET, SOCK_DGRAM, 0);
    int fds[3] = {-1, -1, -1};
    bool ready = false;
    socklen_t len = sizeof addr;
    if (peer < 0 ||
        port_bind(peer, (struct sockaddr *)&addr, sizeof addr) != 0 ||
        getsockname(PORT_FD_ARG(peer), (struct sockaddr *)&addr, &len) != 0)
        goto cleanup;
    for (unsigned i = 0; i < 3; i++) {
        fds[i] = port_socket(AF_INET, SOCK_DGRAM, 0);
        if (fds[i] < 0 ||
            port_connect(fds[i], (struct sockaddr *)&addr, sizeof addr) != 0)
            goto cleanup;
    }
    SocksConfig cfg = {0};
    cfg.listen_addr.sin_family = AF_INET;
    cfg.listen_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    cfg.listen_str = "127.0.0.1:0";
    cfg.inner_ip = 0xc6120002u;
    cfg.gateway = 0xc6120001u;
    cfg.mtu = 1380;
    cfg.sid = 11;
    cfg.token = 111;
    snprintf(cfg.dns, sizeof cfg.dns, "127.0.0.1");
    cfg.reauth_at = now_ms();
    cfg.reauth = loop_reauth;
    struct loop_case c = {
        .live = &cfg, .initial = cfg, .original = fds[0],
        .rejected = fds[1], .replacement = fds[2],
        .stop_during_wait = stop_during_wait
    };
    cfg.reauth_ud = &c;
    observing = &c;
    atomic_store(&g_user_stop, false);
    int r = run_socks(fds[0], &cfg);
    observing = NULL;
    CHECK(r == 0 && c.waits > 0 && !c.bad_wait &&
          !valid_fd(fds[0]) && !valid_fd(fds[1]) &&
          g_sockfd == -1 && g_socks_cfg == NULL && g_flows == NULL,
          "event loop retains old session only during backoff and releases ownership");
    if (stop_during_wait) {
        CHECK(c.attempts == 1 && g_ns.netif == NULL && valid_fd(fds[2]),
              "event loop can stop safely before rebuild retry");
    } else {
        CHECK(c.attempts == 2 && g_ns.netif != NULL && cfg.reauth_at == 0 &&
              cfg.inner_ip == 0xc6120002u && g_ns.ip == cfg.inner_ip &&
              !valid_fd(fds[2]),
              "event loop rebuilds even when retry returns the original carrier");
    }
    ready = true;
cleanup:
    for (unsigned i = 0; i < 3; i++)
        if (fds[i] >= 0 && valid_fd(fds[i])) port_close(fds[i]);
    if (peer >= 0) port_close(peer);
    return ready;
}

int main(void)
{
    port_socket_init();
    int oldfd = port_socket(AF_INET, SOCK_DGRAM, 0);
    if (oldfd < 0 || port_set_nonblock(oldfd, true) != 0)
        return 2;
    static Flow flows[MAX_FLOWS];
    g_flows = flows;
    g_sockfd = oldfd;
    struct inject_reauth inj = { .fd = -1, .result = -1 };
    SocksConfig cfg = {0};
    cfg.inner_ip = 0xc6120002u;
    cfg.gateway = 0xc6120001u;
    cfg.mtu = 1380;
    cfg.sid = 11;
    cfg.token = 111;
    memset(cfg.xor_key, 0x11, sizeof cfg.xor_key);
    snprintf(cfg.dns, sizeof cfg.dns, "127.0.0.1");
    cfg.reauth = fake_reauth;
    cfg.reauth_ud = &inj;
    cfg.gso_ok = 1;
    cfg.gso_mss = 1340;
    cfg.ka_fail = 2;
    cfg.last_rx = 123;
    g_socks_cfg = &cfg;
    if (!ns_init(&g_ns, cfg.inner_ip, cfg.gateway, (uint16_t)cfg.mtu))
        return 2;
    uint8_t old_header[8];
    pkt_hdr(PT_DATA, cfg.encryption, cfg.sid, cfg.token, old_header);
    ns_set_outer(&g_ns, old_header, cfg.xor_key);
    /* Queue an actual inner SYN without sending it anywhere. It must
     * survive failed preparation and be discarded only on success. */
    if (ns_connect(&g_ns, 40000, 0xc6120001u, 12345) < 0 ||
        ns_tx_peek(&g_ns) == NULL)
        return 2;
    int old_count = g_ns.tx_count;
    SocksConfig old = cfg;
    uint64_t before = now_ms();
    int nfd = socks_reauth_tunnel(&cfg);
    socks_reauth_swap(&oldfd, nfd, &cfg);
    CHECK(nfd < 0 && same_session(&cfg, &old), "failed callback leaves session fields intact");
    CHECK(cfg.reauth_at >= before + SOCKS_KEEPALIVE_MS, "failed callback schedules retry");
    CHECK(valid_fd(oldfd) && g_sockfd == oldfd && g_ns.tx_count == old_count,
          "failed callback keeps old fd and queued packets");

    int failed_fd = port_socket(AF_INET, SOCK_DGRAM, 0);
    if (failed_fd < 0) return 2;
    inj.fd = failed_fd;
    inj.result = 0;
    fail_nonblock_fd = failed_fd;
    before = now_ms();
    nfd = socks_reauth_tunnel(&cfg);
    socks_reauth_swap(&oldfd, nfd, &cfg);
    fail_nonblock_fd = -1;
    CHECK(nfd < 0 && !valid_fd(failed_fd), "failed nonblock closes replacement fd");
    CHECK(valid_fd(oldfd) && g_sockfd == oldfd, "failed nonblock preserves original fd");
    CHECK(same_session(&cfg, &old) && memcmp(g_ns.outer_hdr, old_header, 8) == 0 &&
          memcmp(g_ns.xor_key, old.xor_key, sizeof cfg.xor_key) == 0,
          "failed nonblock preserves old session and framing");
    CHECK(g_ns.tx_count == old_count && cfg.gso_ok == old.gso_ok &&
          cfg.gso_mss == old.gso_mss && cfg.last_rx == old.last_rx &&
          cfg.ka_fail == old.ka_fail && cfg.session_lost == old.session_lost,
          "failed nonblock preserves old queue and health state");
    CHECK(cfg.reauth_at >= before + SOCKS_KEEPALIVE_MS, "failed nonblock schedules retry");
    CHECK(check_prepared_rx(oldfd, &cfg, false),
          "old carrier after failed replacement drains empty and nonempty UDP");
    CHECK(check_prepared_rx(oldfd, &cfg, true),
          "old carrier after failed replacement drains exhausted RX pool");

    int replacement = port_socket(AF_INET, SOCK_DGRAM, 0);
    if (replacement < 0) return 2;
    inj.fd = replacement;
    before = now_ms();
    nfd = socks_reauth_tunnel(&cfg);
    CHECK(nfd == replacement && valid_fd(oldfd) && valid_fd(replacement),
          "successful preparation leaves both fd owners until swap");
    int previous = oldfd;
    socks_reauth_swap(&oldfd, nfd, &cfg);
    CHECK(oldfd == replacement && g_sockfd == replacement && valid_fd(replacement) &&
          !valid_fd(previous), "successful swap closes only old fd");
    CHECK(check_prepared_rx(oldfd, &cfg, false),
          "prepared replacement drains empty and nonempty UDP");
    CHECK(check_prepared_rx(oldfd, &cfg, true),
          "prepared replacement drains exhausted RX pool");
    uint8_t new_header[8];
    pkt_hdr(PT_DATA_ENC, 1, 22, 222, new_header);
    CHECK(cfg.sid == 22 && cfg.token == 222 && cfg.encryption == 1 &&
          cfg.xor_key[0] == 0x22 && strcmp(cfg.dns, "127.0.0.2") == 0 &&
          memcmp(g_ns.outer_hdr, new_header, 8) == 0 && g_ns.xor_key[0] == 0x22,
          "successful retry publishes the replacement session and header");
    CHECK(cfg.reauth_at == 0 && cfg.last_rx >= before && cfg.ka_fail == 0 &&
          !cfg.session_lost && cfg.gso_ok == 0 && cfg.gso_mss == 0 &&
          ns_tx_peek(&g_ns) == NULL, "successful retry resets health, GSO and old queue");
    /* A reassigned carrier needs an actual netstack rebuild. If netif_add
     * fails after teardown, the next re-auth must retry that rebuild, even
     * when the server repeats the newly assigned IP/MTU. */
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    Flow *flow = flow_alloc(&local);
    if (flow == NULL) return 2;
    flow->fd = port_socket(AF_INET, SOCK_STREAM, 0);
    flow->reply_sent = true;
    if (flow->fd < 0) return 2;
    open_tcp_connection(flow, 0xc6120001u, 12345);
    if (flow->ns_idx < 0) return 2;
    Flow *resolving = flow_alloc(&local);
    if (resolving == NULL) return 2;
    resolving->fd = port_socket(AF_INET, SOCK_STREAM, 0);
    resolving->state = ST_RESOLVING;
    if (resolving->fd < 0) return 2;
    old = cfg;
    previous = oldfd;
    failed_fd = port_socket(AF_INET, SOCK_DGRAM, 0);
    if (failed_fd < 0) return 2;
    inj.fd = failed_fd;
    inj.reassign = true;
    reauth_fail_next_stack();
    before = now_ms();
    nfd = socks_reauth_tunnel(&cfg);
    socks_reauth_swap(&oldfd, nfd, &cfg);
    CHECK(nfd < 0 && !valid_fd(failed_fd) && g_ns.netif == NULL,
          "failed rebuild releases new socket and marks stack invalid");
    CHECK(valid_fd(oldfd) && oldfd == previous && g_sockfd == oldfd &&
          same_session(&cfg, &old), "failed rebuild preserves old session and socket");
    CHECK(cfg.reauth_at >= before + SOCKS_KEEPALIVE_MS &&
          cfg.last_rx == old.last_rx && cfg.ka_fail == old.ka_fail,
          "failed rebuild schedules retry without marking healthy");

    replacement = port_socket(AF_INET, SOCK_DGRAM, 0);
    if (replacement < 0) return 2;
    inj.fd = replacement;
    before = now_ms();
    nfd = socks_reauth_tunnel(&cfg);
    socks_reauth_swap(&oldfd, nfd, &cfg);
    CHECK(nfd == replacement && oldfd == replacement && g_sockfd == replacement &&
          valid_fd(replacement) && !valid_fd(previous),
          "retry after failed rebuild swaps exactly the owned fds");
    pkt_hdr(PT_DATA, 0, 33, 333, new_header);
    CHECK(g_ns.netif != NULL && g_ns.ip == 0xc6120102u && g_ns.mtu == 1360 &&
          cfg.inner_ip == g_ns.ip && cfg.gateway == 0xc6120101u &&
          cfg.mtu == (int)g_ns.mtu && cfg.sid == 33 && cfg.token == 333 &&
          memcmp(g_ns.outer_hdr, new_header, 8) == 0 && g_ns.xor_key[0] == 0x33 &&
          strcmp(cfg.dns, "127.0.0.3") == 0,
          "retry rebuilds the new carrier and publishes its session");
    CHECK(cfg.reauth_at == 0 && cfg.last_rx >= before &&
          cfg.ka_fail == 0 && !cfg.session_lost,
          "successful rebuild resets health and retry schedule");
    TcpConn *conn = ns_conn(&g_ns, flow->ns_idx);
    CHECK(flow->state == ST_CONNECTING && flow->reply_sent && conn != NULL &&
          conn->pcb != NULL && conn->state == NS_SYN_SENT,
          "active flow receives a new inner connection without a duplicate reply");
    CHECK(resolving->state == ST_CLOSING && resolving->output.len > 0,
          "retired DNS flow receives a SOCKS error");
    if (g_ns.netif != NULL) ns_abort(&g_ns, flow->ns_idx);
    flow_free(flow);
    flow_free(resolving);
    if (valid_fd(oldfd)) port_close(oldfd);
    g_sockfd = -1;
    g_socks_cfg = NULL;
    g_flows = NULL;
    if (!run_loop_case(false) || !run_loop_case(true))
        return 2;
    CHECK(check_startup_nonblock_failure(1),
          "listener nonblock failure aborts before any receive");
    CHECK(check_startup_nonblock_failure(2),
          "initial carrier nonblock failure aborts before any receive");
    return failures ? 1 : 0;
}
