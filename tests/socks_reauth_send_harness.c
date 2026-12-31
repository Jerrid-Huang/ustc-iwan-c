/* Actual local SOCKS listener/event loop; inject hard or transient UDP
 * send errors and use a synthetic re-auth callback. No external service. */
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include "common.h"
#include "protocol.h"

enum scenario {
    RENEW, OLD_RECOVERS, STOP_BACKOFF, TRANSIENT, LEGACY,
    STOP_FIRST_SEND, STOP_RETRY_SEND, STOP_AFTER_SEND, STOP_IN_REAUTH,
    STOP_DURING_RECV
};
struct test_case {
    enum scenario mode;
    struct sockaddr_in listener;
    int oldfd, replacement;
    atomic_uint attempts;
    atomic_bool done, thread_error;
    uint64_t attempt_at[2];
    uint64_t stopped_at;
    unsigned hard_sends, transient_sends, old_sends, new_sends, fresh_sends, recv_faults;
};
static struct test_case *running;
static void stop_test(void);

/* Distinguish the post-renewal request from a SYN re-emitted for the
 * original flow while the carrier is rebuilt. All packets here are our
 * own unencrypted IPv4 loopback test traffic. */
enum { INITIAL_PORT = 12345, RENEW_PORT = 12346 };

static bool is_fresh_syn(const struct iovec *iov)
{
    static const uint8_t outer[] = {PT_DATA, 0, 0, 22, 0, 0, 0, 222};
    static const uint8_t src[] = {198, 18, 1, 2};
    const uint8_t *p = iov->iov_base;
    size_t len = iov->iov_len;
    if (len < IWAN_HDR_LEN + 40 || memcmp(p, outer, sizeof outer) != 0)
        return false;
    const uint8_t *ip = p + IWAN_HDR_LEN;
    size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
    if ((ip[0] >> 4) != 4 || ip[9] != 6 || ihl < 20 ||
        ihl + 20 > len - IWAN_HDR_LEN || memcmp(ip + 12, src, sizeof src) != 0)
        return false;
    const uint8_t *tcp = ip + ihl;
    return ((unsigned)tcp[2] << 8 | tcp[3]) == RENEW_PORT &&
           (tcp[13] & 0x12) == 0x02;  /* SYN, not SYN-ACK */
}

static void stop_after_new_send(struct test_case *t)
{
    /* The old flow can send immediately after a rebuild: stopping there
     * used to race the helper thread's fresh connect against teardown.
     * Require the actual new local request on the replacement carrier. */
    if (t->mode != RENEW || t->fresh_sends > 0)
        stop_test();
}

static void maybe_stop_during_send(struct test_case *t)
{
    if ((t->mode == STOP_FIRST_SEND && atomic_load(&t->attempts) == 0) ||
        (t->mode == STOP_RETRY_SEND && atomic_load(&t->attempts) != 0)) {
        /* Teardown may send again; measure from the first stop. */
        if (!t->stopped_at) t->stopped_at = now_ms();
        stop_test();
    }
}

static int inject_sendmmsg(int fd, struct mmsghdr *msgs, unsigned vlen, int flags)
{
    struct test_case *t = running;
    if (t && fd == t->oldfd) {
        if (t->mode == TRANSIENT) {
            if (t->transient_sends++ == 0) {
                errno = EAGAIN;
                return -1;
            }
        } else if (t->mode != STOP_DURING_RECV &&
                   (t->mode != OLD_RECOVERS || atomic_load(&t->attempts) == 0)) {
            ++t->hard_sends;
            maybe_stop_during_send(t);
            errno = EIO;
            return -1;
        }
    }
    int n = port_sendmmsg(fd, msgs, vlen, flags);
    if (t && n > 0) {
        if (fd == t->oldfd) {
            t->old_sends += (unsigned)n;
            if (t->mode != STOP_DURING_RECV) stop_test();
        } else if (fd == t->replacement) {
            t->new_sends += (unsigned)n;
            /* sendmmsg reports complete datagrams; the macOS emulation
             * need not fill msg_len. Each fixture packet is one iovec. */
            for (int i = 0; i < n; ++i)
                if (msgs[i].msg_hdr.msg_iovlen == 1 &&
                    is_fresh_syn(msgs[i].msg_hdr.msg_iov))
                    ++t->fresh_sends;
            stop_after_new_send(t);
        }
    }
    return n;
}

static ssize_t observe_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    struct test_case *t = running;
    /* An old-fd GSO attempt must also fail under the hard-error fault. */
    if (t && fd == t->oldfd && t->mode != TRANSIENT &&
        t->mode != STOP_DURING_RECV &&
        (t->mode != OLD_RECOVERS || atomic_load(&t->attempts) == 0)) {
        ++t->hard_sends;
        maybe_stop_during_send(t);
        errno = EIO;
        return -1;
    }
    ssize_t n = port_sendmsg(fd, msg, flags);
    if (t && n > 0) {
        if (fd == t->oldfd) {
            ++t->old_sends;
            if (t->mode != STOP_DURING_RECV) stop_test();
        } else if (fd == t->replacement) {
            ++t->new_sends;
            /* GSO sends one complete packet per iovec. Inspect only
             * iovecs wholly covered by the successful byte count. */
            size_t remain = (size_t)n;
            for (size_t i = 0; i < (size_t)msg->msg_iovlen; ++i) {
                const struct iovec *v = &msg->msg_iov[i];
                if (v->iov_len > remain)
                    break;
                if (is_fresh_syn(v))
                    ++t->fresh_sends;
                remain -= v->iov_len;
            }
            stop_after_new_send(t);
        }
    }
    return n;
}

static int observe_poll(struct pollfd *fds, nfds_t nfds, int timeout);
static int observe_recvmmsg(int fd, struct mmsghdr *msgs, unsigned count,
                           int flags, struct timespec *timeout)
{
    struct test_case *t = running;
    /* First allow a complete local CONNECT request to generate its SYN.
     * Then inject an ordinary local carrier receive error concurrently
     * with explicit shutdown, before the receive-error branch can retry. */
    if (t && t->mode == STOP_DURING_RECV && fd == t->oldfd &&
        t->old_sends > 0 && t->recv_faults == 0) {
        ++t->recv_faults;
        t->stopped_at = now_ms();
        stop_test();
        errno = EIO;
        return -1;
    }
    return port_recvmmsg(fd, msgs, count, flags, timeout);
}

#define port_recvmmsg observe_recvmmsg
#define port_sendmmsg inject_sendmmsg
#define port_sendmsg observe_sendmsg
#define port_poll observe_poll
#include "../src/common/socks.c"
#undef port_poll
#undef port_recvmmsg
#undef port_sendmsg
#undef port_sendmmsg

static void stop_test(void) { on_sig(0); }

/* Stop after the hard send has already marked session_lost, but before
 * the next event-loop turn can consume it. This is independent of OS
 * scheduling and makes the exit-status race reproducible. */
static int observe_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    struct test_case *t = running;
    if (t && t->mode == STOP_AFTER_SEND && atomic_load(&t->attempts) != 0 &&
        g_socks_cfg && g_socks_cfg->session_lost) {
        if (!t->stopped_at) t->stopped_at = now_ms();
        stop_test();
        return 0;
    }
    return port_poll(fds, nfds, timeout);
}

static int reauth(void *opaque, SocksConfig *cfg, int *outfd)
{
    struct test_case *t = opaque;
    unsigned n = atomic_load(&t->attempts);
    if (n < 2) t->attempt_at[n] = now_ms();
    atomic_store(&t->attempts, n + 1);
    if (t->mode == RENEW && n == 1) {
        /* Exercise recovery onto a prepared replacement carrier. The
         * local client will issue a fresh request on the same listener. */
        cfg->inner_ip = 0xc6120102u;
        cfg->gateway = 0xc6120101u;
        cfg->sid = 22;
        cfg->token = 222;
        *outfd = t->replacement;
        return 0;
    }
    if (t->mode == STOP_IN_REAUTH && n == 0) {
        t->stopped_at = now_ms();
        stop_test();
    }
    if (n >= 1) stop_test();   /* bound any unexpectedly repeated attempts */
    return -1;
}

static int connect_and_request(struct test_case *t, uint16_t target_port)
{
    int fd = -1;
    uint64_t deadline = now_ms() + 5000;
    bool connected = false;
    do {
        if (fd >= 0) port_close(fd);
        fd = port_socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0 && port_connect(fd, (struct sockaddr *)&t->listener,
                                    sizeof t->listener) == 0) {
            connected = true;
            break;
        }
        port_sleep_ms(10);
    } while (!atomic_load(&t->done) && now_ms() < deadline);
    /* Greeting plus pipelined CONNECT to the synthetic inner address.
     * The real listener parses this and generates the outgoing SYN. */
    const uint8_t handshake[] = {5,1,0, 5,1,0,1,198,18,0,1,
                                 (uint8_t)(target_port >> 8), (uint8_t)target_port};
    size_t sent = 0;
    while (connected && sent < sizeof handshake) {
        ssize_t n = port_send(fd, handshake + sent, sizeof handshake - sent, 0);
        if (n <= 0) break;
        sent += (size_t)n;
    }
    if (sent == sizeof handshake)
        return fd;
    if (fd >= 0) port_close(fd);
    return -1;
}

static void *local_client(void *opaque)
{
    struct test_case *t = opaque;
    int fd = connect_and_request(t, INITIAL_PORT);
    if (fd < 0) {
        atomic_store(&t->thread_error, true);
        stop_test();
        return NULL;
    }
    uint64_t deadline = now_ms() + 25000;
    bool retried = false;
    while (!atomic_load(&t->done) && !g_user_stop && now_ms() < deadline) {
        if (t->mode == STOP_BACKOFF && atomic_load(&t->attempts) >= 1) {
            port_sleep_ms(50);
            t->stopped_at = now_ms();
            stop_test();
            break;
        }
        if (t->mode == RENEW && !retried && atomic_load(&t->attempts) >= 2) {
            /* An unanswered original SYN may have exhausted its TCP
             * retransmissions during the 10s outage. Open a fresh local
             * request through the SAME listener after tunnel recovery. */
            retried = true;
            port_close(fd);
            fd = connect_and_request(t, RENEW_PORT);
            if (fd < 0) {
                atomic_store(&t->thread_error, true);
                stop_test();
                break;
            }
        }
        port_sleep_ms(10);
    }
    if (!atomic_load(&t->done) && !g_user_stop) {
        atomic_store(&t->thread_error, true);
        stop_test();
    }
    if (fd >= 0) port_close(fd);
    return NULL;
}

static bool socket_valid(int fd)
{
    int type;
    socklen_t len = sizeof type;
    return port_getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0;
}

static int bind_local(int type, struct sockaddr_in *addr)
{
    memset(addr, 0, sizeof *addr);
    addr->sin_family = AF_INET;
    addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = port_socket(AF_INET, type, 0);
    if (fd < 0) return -1;
    socklen_t len = sizeof *addr;
    if (port_bind(fd, (struct sockaddr *)addr, sizeof *addr) != 0 ||
        getsockname(PORT_FD_ARG(fd), (struct sockaddr *)addr, &len) != 0) {
        port_close(fd);
        return -1;
    }
    return fd;
}

static bool run_case(enum scenario mode)
{
    struct sockaddr_in peer_addr;
    struct test_case t = {.mode = mode, .oldfd = -1, .replacement = -1};
    int peer = bind_local(SOCK_DGRAM, &peer_addr);
    int reserve = bind_local(SOCK_STREAM, &t.listener);
    bool ok = false;
    if (peer < 0 || reserve < 0) goto cleanup;
    port_close(reserve);
    reserve = -1;
    t.oldfd = port_socket(AF_INET, SOCK_DGRAM, 0);
    t.replacement = port_socket(AF_INET, SOCK_DGRAM, 0);
    if (t.oldfd < 0 || t.replacement < 0 ||
        port_connect(t.oldfd, (struct sockaddr *)&peer_addr, sizeof peer_addr) != 0 ||
        port_connect(t.replacement, (struct sockaddr *)&peer_addr, sizeof peer_addr) != 0)
        goto cleanup;

    SocksConfig cfg = {0};
    cfg.listen_addr = t.listener;
    cfg.listen_str = "127.0.0.1:test";
    cfg.inner_ip = 0xc6120002u;
    cfg.gateway = 0xc6120001u;
    cfg.mtu = 1380;
    cfg.sid = 11;
    cfg.token = 111;
    snprintf(cfg.dns, sizeof cfg.dns, "127.0.0.1");
    cfg.reauth = mode == LEGACY ? NULL : reauth;
    cfg.reauth_ud = &t;
    pthread_t thread;
    atomic_store(&g_user_stop, false);
    running = &t;
    if (pthread_create(&thread, NULL, local_client, &t) != 0) {
        running = NULL;
        goto cleanup;
    }
    int result = run_socks(t.oldfd, &cfg);
    uint64_t ended = now_ms();
    atomic_store(&t.done, true);
    pthread_join(thread, NULL);
    running = NULL;
    unsigned attempts = atomic_load(&t.attempts);
    uint64_t gap = attempts >= 2 ? t.attempt_at[1] - t.attempt_at[0] : 0;
    uint64_t stop_ms = t.stopped_at ? ended - t.stopped_at : 0;
    ok = !atomic_load(&t.thread_error) && !socket_valid(t.oldfd);
    switch (mode) {
    case RENEW:
        ok = ok && result == 0 && attempts == 2 && gap >= SOCKS_KEEPALIVE_MS &&
             gap < 20000 && t.hard_sends > 1 && t.hard_sends <= 200 &&
             t.new_sends > 0 && t.fresh_sends > 0 && !socket_valid(t.replacement) &&
             cfg.reauth_at == 0 && !cfg.session_lost && cfg.ka_fail == 0 &&
             cfg.sid == 22 && cfg.inner_ip == 0xc6120102u;
        break;
    case OLD_RECOVERS:
        ok = ok && result == 0 && attempts == 1 && t.hard_sends > 0 &&
             t.old_sends > 0 && cfg.reauth_at > ended && cfg.sid == 11;
        break;
    case STOP_BACKOFF:
        ok = ok && result == 0 && attempts == 1 && t.stopped_at > 0 &&
             stop_ms < 1500 && cfg.reauth_at > ended && !cfg.session_lost;
        break;
    case TRANSIENT:
        ok = ok && result == 0 && attempts == 0 && t.transient_sends >= 2 &&
             t.hard_sends == 0 && t.old_sends > 0 && cfg.reauth_at == 0;
        break;
    case LEGACY:
        ok = ok && result == 1 && attempts == 0 && t.hard_sends > 0;
        break;
    case STOP_FIRST_SEND:
        ok = ok && result == 0 && attempts == 0 && t.hard_sends > 0 &&
             t.stopped_at > 0 && stop_ms < 1500 && cfg.reauth_at == 0 &&
             !cfg.session_lost;
        break;
    case STOP_RETRY_SEND:
    case STOP_AFTER_SEND:
    case STOP_IN_REAUTH:
        ok = ok && result == 0 && attempts == 1 && t.hard_sends > 0 &&
             t.stopped_at > 0 && stop_ms < 1500 && cfg.reauth_at > ended &&
             !cfg.session_lost;
        break;
    case STOP_DURING_RECV:
        ok = ok && result == 0 && attempts == 0 && t.old_sends > 0 &&
             t.recv_faults == 1 && t.stopped_at > 0 && stop_ms < 1500 &&
             cfg.reauth_at == 0 && !cfg.session_lost;
        break;
    }
    printf("%s: scenario=%d attempts=%u gap_ms=%llu hard_sends=%u old_sends=%u "
           "new_sends=%u fresh_sends=%u stop_ms=%llu result=%d\n", ok ? "PASS" : "FAIL",
           (int)mode, attempts, (unsigned long long)gap, t.hard_sends, t.old_sends,
           t.new_sends, t.fresh_sends, (unsigned long long)stop_ms, result);
cleanup:
    if (reserve >= 0) port_close(reserve);
    if (peer >= 0) port_close(peer);
    if (t.oldfd >= 0 && socket_valid(t.oldfd)) port_close(t.oldfd);
    if (t.replacement >= 0 && socket_valid(t.replacement)) port_close(t.replacement);
    return ok;
}

int main(void)
{
    port_socket_init();
    unsigned failures = 0;
    for (int i = RENEW; i <= STOP_DURING_RECV; i++)
        if (!run_case((enum scenario)i)) ++failures;
    return failures ? 1 : 0;
}
