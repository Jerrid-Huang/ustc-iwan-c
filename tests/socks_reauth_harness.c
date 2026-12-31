/* Rootless re-auth fault injection. Compile the production event-loop TU
 * with only its fd-setup call redirected; all socket ownership, cfg,
 * queue, DNS and session-transition code remains the real implementation.
 * No authenticating service, credentials or TUN device are involved. */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "common.h"

static int fail_nonblock_fd = -1;
static int inject_nonblock(int fd, bool enabled)
{
    if (enabled && fd == fail_nonblock_fd) {
        errno = EIO;
        return -1;
    }
    return port_set_nonblock(fd, enabled);
}

#define port_set_nonblock inject_nonblock
#include "../src/common/socks.c"
#undef port_set_nonblock

struct inject_reauth {
    int fd;
    int result;
};

static int fake_reauth(void *opaque, SocksConfig *cfg, int *out_fd)
{
    const struct inject_reauth *inj = opaque;
    cfg->sid = 22;
    cfg->token = 222;
    cfg->encryption = 1;
    memset(cfg->xor_key, 0x22, sizeof cfg->xor_key);
    snprintf(cfg->dns, sizeof cfg->dns, "127.0.0.2");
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
    uint8_t new_header[8];
    pkt_hdr(PT_DATA_ENC, 1, 22, 222, new_header);
    CHECK(cfg.sid == 22 && cfg.token == 222 && cfg.encryption == 1 &&
          cfg.xor_key[0] == 0x22 && strcmp(cfg.dns, "127.0.0.2") == 0 &&
          memcmp(g_ns.outer_hdr, new_header, 8) == 0 && g_ns.xor_key[0] == 0x22,
          "successful retry publishes the replacement session and header");
    CHECK(cfg.reauth_at == 0 && cfg.last_rx >= before && cfg.ka_fail == 0 &&
          !cfg.session_lost && cfg.gso_ok == 0 && cfg.gso_mss == 0 &&
          ns_tx_peek(&g_ns) == NULL, "successful retry resets health, GSO and old queue");
    if (valid_fd(oldfd)) port_close(oldfd);
    g_sockfd = -1;
    g_socks_cfg = NULL;
    g_flows = NULL;
    return failures ? 1 : 0;
}
