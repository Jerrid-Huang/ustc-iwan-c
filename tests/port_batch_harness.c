/* Rootless portability test for the actual socket batching wrappers.
 * All datagrams are ordinary local loopback fixtures; no iWAN service,
 * credentials, TUN device or privileged operation is used. */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "common.h"

#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL: %s (line %d) errno=%d\n", #cond, __LINE__, errno); \
    goto cleanup; } } while (0)

enum { VLEN = 64, DATA_LEN = 1388, REPS = 2000 };

static void setup_rx(struct mmsghdr *m, struct iovec *v,
                     uint8_t data[VLEN][DATA_LEN], unsigned n)
{
    memset(m, 0, (size_t)n * sizeof *m);
    for (unsigned i = 0; i < n; i++) {
        v[i].iov_base = data[i];
        v[i].iov_len = DATA_LEN;
        m[i].msg_hdr.msg_iov = &v[i];
        m[i].msg_hdr.msg_iovlen = PORT_MSG_IOVLEN(1);
    }
}

/* UDP loopback delivery may be asynchronous on some hosts. Don't
 * turn a scheduling delay into a false batch-semantics failure. */
static int recv_wait(int fd, struct mmsghdr *msgs, unsigned n, int flags)
{
    uint64_t until = now_ms() + 1000;
    do {
        int got = port_recvmmsg(fd, msgs, n, flags, NULL);
        if (got > 0) return got;
        if (got < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            return -1;
        struct pollfd pfd = {.fd = PORT_FD_ARG(fd), .events = POLLIN};
        if (port_poll(&pfd, 1, 50) < 0 && errno != EINTR)
            return -1;
    } while (now_ms() < until);
    return -1;
}

static int run(int flags)
{
    int rx = -1, tx = -1, rc = 1;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t addrlen = sizeof addr;
    rx = port_socket(AF_INET, SOCK_DGRAM, 0);
    tx = port_socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(rx >= 0 && tx >= 0);
    CHECK(port_bind(rx, (struct sockaddr *)&addr, sizeof addr) == 0);
    CHECK(getsockname(PORT_FD_ARG(rx), (struct sockaddr *)&addr, &addrlen) == 0);
    CHECK(port_connect(tx, (struct sockaddr *)&addr, sizeof addr) == 0);
    struct timeval timeout = {.tv_sec = 1};
    CHECK(port_setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) == 0);
    int rcv = 512 * 1024;
    (void)port_setsockopt(rx, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv);

    struct mmsghdr rm[VLEN], sm[VLEN];
    struct iovec ri[VLEN], si[VLEN];
    uint8_t rxdata[VLEN][DATA_LEN], source[VLEN][DATA_LEN];
    for (unsigned i = 0; i < VLEN; i++)
        for (unsigned j = 0; j < DATA_LEN; j++)
            source[i][j] = (uint8_t)(i * 17u + j * 3u);
    setup_rx(rm, ri, rxdata, VLEN);
    if (flags == MSG_DONTWAIT) {
        /* A caller without a nonblocking setup guarantee still gets the
         * wrapper's original MSG_DONTWAIT contract. */
        CHECK(port_recvmmsg(rx, rm, VLEN, MSG_DONTWAIT, NULL) < 0 &&
              (errno == EAGAIN || errno == EWOULDBLOCK));
        puts("PASS: per-call nonblocking on initially blocking UDP socket");
    }
    CHECK(port_set_nonblock(rx, true) == 0);
    CHECK(port_recvmmsg(rx, rm, VLEN, flags, NULL) < 0 &&
          (errno == EAGAIN || errno == EWOULDBLOCK));
    puts("PASS: empty nonblocking datagram batch");

    /* The data path uses both one-iovec and scatter/gather datagrams. */
    memset(sm, 0, sizeof sm);
    struct iovec scatter[2] = {{.iov_base = source[0], .iov_len = 37},
                              {.iov_base = source[0] + 37, .iov_len = 61}};
    sm[0].msg_hdr.msg_iov = scatter;
    sm[0].msg_hdr.msg_iovlen = PORT_MSG_IOVLEN(2);
    si[1] = (struct iovec){.iov_base = source[1], .iov_len = 123};
    si[2] = (struct iovec){.iov_base = source[2], .iov_len = 567};
    for (unsigned i = 1; i < 3; i++) {
        sm[i].msg_hdr.msg_iov = &si[i];
        sm[i].msg_hdr.msg_iovlen = PORT_MSG_IOVLEN(1);
    }
    CHECK(port_sendmmsg(tx, sm, 3, 0) == 3);
    int received = 0;
    while (received < 3) {
        int got = recv_wait(rx, rm + received, VLEN - (unsigned)received, flags);
        CHECK(got > 0 && got <= 3 - received);
        received += got;
    }
    CHECK(port_recvmmsg(rx, rm + 3, VLEN - 3, flags, NULL) < 0 &&
          (errno == EAGAIN || errno == EWOULDBLOCK));
    const size_t lens[] = {98, 123, 567};
    for (unsigned i = 0; i < 3; i++) {
        CHECK(rm[i].msg_len == lens[i] && !(rm[i].msg_hdr.msg_flags & MSG_TRUNC));
        CHECK(memcmp(rxdata[i], source[i], lens[i]) == 0);
    }
    puts("PASS: partial receive and mixed scatter/gather byte boundaries");

    /* Each wrapper must report truncation, then clear that flag for a
     * subsequent complete datagram using the same message descriptor. */
    ri[0].iov_len = 16;
    CHECK(port_send(tx, source[0], 128, 0) == 128);
    CHECK(recv_wait(rx, rm, 1, flags) == 1);
    CHECK(rm[0].msg_hdr.msg_flags & MSG_TRUNC);
    CHECK(memcmp(rxdata[0], source[0], 16) == 0);
    ri[0].iov_len = DATA_LEN;
    CHECK(port_send(tx, source[1], 128, 0) == 128);
    CHECK(recv_wait(rx, rm, 1, flags) == 1);
    CHECK(!(rm[0].msg_hdr.msg_flags & MSG_TRUNC) && rm[0].msg_len == 128);
    CHECK(memcmp(rxdata[0], source[1], 128) == 0);
    puts("PASS: truncation flag and descriptor reuse");

    /* Non-gating mechanism benchmark; the host/runner, not a fixed
     * throughput threshold, determines the measured speed. */
    memset(sm, 0, sizeof sm);
    for (unsigned i = 0; i < VLEN; i++) {
        si[i] = (struct iovec){.iov_base = source[i], .iov_len = DATA_LEN};
        sm[i].msg_hdr.msg_iov = &si[i];
        sm[i].msg_hdr.msg_iovlen = PORT_MSG_IOVLEN(1);
    }
    const unsigned sizes[] = {1, 8, 32};
    for (unsigned k = 0; k < sizeof sizes / sizeof sizes[0]; k++) {
        unsigned n = sizes[k];
        (void)port_now_us();
        uint64_t start = port_now_us();
        for (unsigned rep = 0; rep < REPS; rep++) {
            CHECK(port_sendmmsg(tx, sm, n, 0) == (int)n);
            int recv_count = 0;
            while (recv_count < (int)n) {
                int got = recv_wait(rx, rm + recv_count, n - (unsigned)recv_count, flags);
                CHECK(got > 0 && got <= (int)n - recv_count);
                for (int i = recv_count; i < recv_count + got; i++) {
                    CHECK(rm[i].msg_len == DATA_LEN);
                    CHECK(memcmp(rxdata[i], source[i], DATA_LEN) == 0);
                }
                recv_count += got;
            }
        }
        uint64_t elapsed = port_now_us() - start;
        if (elapsed) printf("batch=%u flags=%d verified datagrams=%u MB/s=%.1f\n", n, flags,
                            n * REPS, (double)n * (double)REPS * (double)DATA_LEN / (double)elapsed);
    }
    puts("PASS: repeated local byte-exact batches");
    /* Compare the explicit per-call nonblocking path with a socket
     * already configured nonblocking. Both must have the same semantics. */
    if (flags == 0) {
        for (unsigned pair = 0; pair < 6; pair++) {
            int empty_flags[] = {pair % 2 ? 0 : MSG_DONTWAIT,
                                 pair % 2 ? MSG_DONTWAIT : 0};
            for (unsigned k = 0; k < 2; k++) {
                const unsigned iterations = 20000;
                uint64_t start = port_now_us();
                for (unsigned i = 0; i < iterations; i++) {
                    CHECK(port_recvmmsg(rx, rm, VLEN, empty_flags[k], NULL) < 0 &&
                          (errno == EAGAIN || errno == EWOULDBLOCK));
                }
                uint64_t elapsed = port_now_us() - start;
                if (elapsed) printf("empty pair=%u batch=%u flags=%d ns/call=%.1f\n",
                                    pair, (unsigned)VLEN, empty_flags[k],
                                    (double)elapsed * 1000.0 / iterations);
            }
        }
        puts("PASS: already-nonblocking empty batch semantics");
    }
    rc = 0;
cleanup:
    if (tx >= 0) port_close(tx);
    if (rx >= 0) port_close(rx);
    return rc;
}

int main(void)
{
    port_socket_init();
    return run(MSG_DONTWAIT) || run(0);
}
