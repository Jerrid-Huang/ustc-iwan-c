/* Exercise the exact production ACK parser and connected auth exchange
 * using only in-memory fixtures. No sockets, system configuration, live
 * credentials or network peers. Including the implementation keeps
 * the private parser out of the API. */
#include "common.h"
#include <errno.h>
#include <string.h>

static ssize_t fixture_send(int fd, const void *buf, size_t len, int flags);
static ssize_t fixture_recv(int fd, void *buf, size_t len, int flags);
static void fixture_sleep(unsigned us);
#define port_send fixture_send
#define port_recv fixture_recv
#define port_sleep_us fixture_sleep
#include "../src/common/auth.c"
#undef port_sleep_us
#undef port_recv
#undef port_send

static const uint32_t fixture_nonce = UINT32_C(0x12345678);
static const uint8_t fixture_ip[4] = {192, 0, 2, 17};
static const uint8_t fixture_gw[4] = {192, 0, 2, 1};
static const uint8_t fixture_dns[4] = {192, 0, 2, 53};
static const uint8_t fixture_mtu[2] = {0x05, 0x78};
static const uint8_t av[4] = {0x12, 0x34, 0x56, 0x78};
static const uint8_t wrong_av[4] = {0xde, 0xad, 0xbe, 0xef};

static unsigned tests, failures;

static void begin(buf_t *b, uint8_t type, uint32_t token)
{
    buf_init(b);
    ctrl_hdr(b, type, 1, 1, token);
}

static void fields(buf_t *b, unsigned mask)
{
    if (mask & 1u) tlv_put(b, T_IP, fixture_ip, sizeof fixture_ip);
    if (mask & 2u) tlv_put(b, T_GATEWAY, fixture_gw, sizeof fixture_gw);
    if (mask & 4u) tlv_put(b, T_DNS, fixture_dns, sizeof fixture_dns);
    if (mask & 8u) tlv_put(b, T_MTU, fixture_mtu, sizeof fixture_mtu);
}

static void check(buf_t *b, const char *name, const char *expected)
{
    AuthResult result = {0};
    char err[256] = "";
    bool ok = parse_ack(b->data, b->len, fixture_nonce, &result,
                        err, sizeof err, NULL) == ACK_COMPLETE;
    ++tests;
    if ((!expected && (!ok || result.mtu != 1400 || result.enc != 1 ||
                      strcmp(result.tun, "192.0.2.17") ||
                      strcmp(result.gw, "192.0.2.1") ||
                      strcmp(result.dns, "192.0.2.53"))) ||
        (expected && (ok || strcmp(err, expected)))) {
        /* Never print frame values (including on regression failures). */
        fprintf(stderr, "FAIL: %s\n", name);
        ++failures;
    }
    buf_free(b);
}

/* Synthetic connected-I/O adapter. Every send must be to the same
 * fixture descriptor and byte-identical to the initial request, apart
 * from the AV trailer in exactly one expected configuration request. */
static const char fixture_user[] = "fixture1";
static const uint8_t fixture_ct[16] = {1, 2, 3};
static struct {
    const buf_t *original;
    const buf_t *replies[4];
    size_t send_count, recv_count, reply_count, config_at;
    bool mismatch;
    size_t fail_send_at;
    unsigned entry_branch;
} wire;

static ssize_t fixture_send(int fd, const void *buf, size_t len, int flags)
{
    ++wire.send_count;
    size_t expected_len = wire.original->len;
    if (wire.send_count == wire.config_at)
        expected_len -= 6;
    if (fd != 91 || flags != 0 || len != expected_len ||
        memcmp(buf, wire.original->data, expected_len) != 0)
        wire.mismatch = true;
    if (wire.send_count == wire.fail_send_at) {
        errno = EIO;
        return -1;
    }
    return (ssize_t)len;
}

static ssize_t fixture_recv(int fd, void *buf, size_t len, int flags)
{
    const buf_t *reply = wire.recv_count < wire.reply_count
        ? wire.replies[wire.recv_count] : NULL;
    ++wire.recv_count;
    if (fd != 91 || flags != 0 || wire.recv_count > wire.reply_count ||
        wire.recv_count != wire.send_count)
        wire.mismatch = true;
    if (!reply) {
        errno = ETIMEDOUT;
        return -1;
    }
    if (len < reply->len) {
        wire.mismatch = true;
        errno = EIO;
        return -1;
    }
    memcpy(buf, reply->data, reply->len);
    return (ssize_t)reply->len;
}

static void fixture_sleep(unsigned us)
{
    if (us != AUTH_RETRY_DELAY_US)
        wire.mismatch = true;
}

/* Also drive the shared CLI auth entry with only the connection boundary
 * replaced. It must select OIDC negotiation explicitly, never from the
 * ordinary authentication entry. All data is a fixed synthetic fixture. */
static uint32_t fixture_rand(void)
{
    return fixture_nonce;
}

static int fixture_auth_normal(const char *server, uint16_t port,
                               const uint8_t *pkt, size_t len, uint32_t nonce,
                               int style, AuthResult *r)
{
    if (strcmp(server, "192.0.2.100") != 0 || port != 6000)
        wire.mismatch = true;
    wire.entry_branch = 1;
    return auth_exchange(91, pkt, len, nonce, style, r, NULL);
}

static int fixture_auth_oidc(const char *server, uint16_t port,
                             const uint8_t *pkt, size_t len, uint32_t nonce,
                             const char *user, AuthResult *r)
{
    if (strcmp(server, "192.0.2.100") != 0 || port != 6000 ||
        strcmp(user, fixture_user) != 0)
        wire.mismatch = true;
    wire.entry_branch = 2;
    return auth_exchange(91, pkt, len, nonce, DO_AUTH_OIDC, r, user);
}

#define rand_u32 fixture_rand
#define do_auth fixture_auth_normal
#define do_auth_oidc fixture_auth_oidc
#include "../src/common/cli_common.c"
#undef do_auth_oidc
#undef do_auth
#undef rand_u32

static void entry_case(const char *name, bool oidc,
                       const buf_t *reply, const buf_t *complete)
{
    ++tests;
    bool two_stage = oidc && complete != NULL;
    size_t nsends = two_stage ? 2u : 1u;
    buf_t open;
    buf_init(&open);
    if (build_open(&open, fixture_user, fixture_ct, 1400, 1, fixture_nonce) != 0) {
        ++failures;
        buf_free(&open);
        return;
    }
    memset(&wire, 0, sizeof wire);
    wire.original = &open;
    wire.replies[0] = reply;
    wire.replies[1] = complete;
    wire.reply_count = nsends;
    wire.config_at = two_stage ? 2u : 0u;
    AuthResult result = {0};
    int fd = authenticate_ex_salted(fixture_user, "fixture-secret",
                                  "01020300000000000000000000000000",
                                  "fixture-salt", 1400, "192.0.2.100", 6000,
                                  oidc ? DO_AUTH_OIDC : DO_AUTH_PUMP, &result);
    bool should_succeed = two_stage || complete == NULL;
    if (wire.mismatch || wire.entry_branch != (oidc ? 2u : 1u) ||
        wire.send_count != nsends || wire.recv_count != nsends ||
        (should_succeed ? fd != 91 || result.tok != 2 : fd != -3 || result.tok != 0)) {
        fprintf(stderr, "FAIL: %s\n", name);
        ++failures;
    }
    buf_free(&open);
}

/* Use the production request builder and production exchange state machine.
 * A timeout is modeled by a NULL reply, not an actual wait. */
static void exchange(const char *name, const char *user,
                     const buf_t *const *replies, size_t nreplies,
                     size_t expected_sends, size_t config_at,
                     size_t fail_send_at, bool succeed)
{
    buf_t open;
    buf_init(&open);
    ++tests;
    if (build_open(&open, fixture_user, fixture_ct, 1400, 1, fixture_nonce) != 0) {
        fprintf(stderr, "FAIL: %s (fixture build)\n", name);
        ++failures;
        buf_free(&open);
        return;
    }
    memset(&wire, 0, sizeof wire);
    wire.original = &open;
    wire.reply_count = nreplies;
    wire.config_at = config_at;
    wire.fail_send_at = fail_send_at;
    for (size_t i = 0; i < nreplies; ++i)
        wire.replies[i] = replies[i];

    AuthResult result;
    memset(&result, 0xa5, sizeof result);
    AuthResult initial;
    memcpy(&initial, &result, sizeof result);
    int fd = auth_exchange(91, open.data, open.len, fixture_nonce,
                           DO_AUTH_OIDC, &result, user);
    bool good = !wire.mismatch && wire.send_count == expected_sends &&
                wire.recv_count == expected_sends - (fail_send_at ? 1u : 0u);
    if (succeed) {
        good = good && fd == 91 && result.tok == 2 &&
            result.mtu == 1400 && result.enc == 1 &&
            strcmp(result.tun, "192.0.2.17") == 0;
    } else {
        good = good && fd == -1 && memcmp(&result, &initial, sizeof result) == 0;
    }
    if (!good) {
        fprintf(stderr, "FAIL: %s\n", name);
        ++failures;
    }
    buf_free(&open);
}

static void echo_fields(buf_t *b, bool wrong_user, bool wrong_nonce)
{
    tlv_put(b, T_USERNAME, wrong_user ? "another1" : fixture_user,
            (uint8_t)(sizeof fixture_user - 1));
    tlv_put(b, T_AUTH_VERIFY, wrong_nonce ? wrong_av : av, sizeof av);
}

static void negotiation_tests(void)
{
    buf_t complete, echo, wrong, partial, reject;
    begin(&complete, PT_OPEN_ACK, 2);
    fields(&complete, 15);
    begin(&echo, PT_OPEN_ACK, 1);
    echo_fields(&echo, false, false);
    begin(&partial, PT_OPEN_ACK, 2);
    fields(&partial, 7);
    begin(&reject, PT_OPEN_REJECT, 0);
    tlv_put(&reject, T_ERR_MSG, "fixture", 7);

    const buf_t *one[] = {&complete};
    const buf_t *two[] = {&echo, &complete};
    exchange("legacy complete ACK", NULL, one, 1, 1, 0, 0, true);
    exchange("OIDC complete ACK", fixture_user, one, 1, 1, 0, 0, true);
    exchange("OIDC echo then complete ACK", fixture_user, two, 2, 2, 2, 0, true);
    entry_case("auth entry selects OIDC two-stage", true, &echo, &complete);
    entry_case("auth entry selects classic and rejects echo", false, &echo, &complete);
    entry_case("auth entry preserves classic complete ACK", false, &complete, NULL);
    entry_case("auth entry preserves OIDC complete ACK", true, &complete, NULL);
    begin(&wrong, PT_OPEN_ACK, 1);
    tlv_put(&wrong, T_AUTH_VERIFY, av, sizeof av);
    tlv_put(&wrong, T_USERNAME, fixture_user, (uint8_t)(sizeof fixture_user - 1));
    two[0] = &wrong;
    exchange("OIDC echo in alternate TLV order", fixture_user, two, 2, 2, 2, 0, true);
    buf_free(&wrong);
    two[0] = &echo;

    exchange("non-OIDC echo rejected", NULL, two, 1, 1, 0, 0, false);
    exchange("empty username cannot negotiate", "", two, 1, 1, 0, 0, false);
    one[0] = &partial;
    exchange("ordinary partial ACK rejected", fixture_user, one, 1, 1, 0, 0, false);
    one[0] = &reject;
    exchange("initial reject not retried", fixture_user, one, 1, 1, 0, 0, false);
    const buf_t *timeouts[] = {NULL, NULL, NULL, NULL};
    exchange("initial timeouts retain existing retries", fixture_user,
             timeouts, 4, 4, 0, 0, false);
    const buf_t *later[] = {NULL, &echo, &complete};
    exchange("verified response after initial retry", fixture_user,
             later, 3, 3, 3, 0, true);

    two[1] = NULL;
    exchange("configuration timeout terminates", fixture_user, two, 2, 2, 2, 0, false);
    two[1] = &echo;
    exchange("duplicate echo terminates", fixture_user, two, 2, 2, 2, 0, false);
    two[1] = &reject;
    exchange("configuration reject terminates", fixture_user, two, 2, 2, 2, 0, false);
    two[1] = &partial;
    exchange("incomplete configuration terminates", fixture_user, two, 2, 2, 2, 0, false);
    exchange("configuration send failure terminates", fixture_user, two, 1, 2, 2, 2, false);
    exchange("initial send failure terminates", fixture_user, two, 0, 1, 0, 1, false);

    /* Valid complete response with an optional verified AV, and several
     * invalid forms, must retain the normal complete-ACK rules. */
    begin(&wrong, PT_OPEN_ACK, 2);
    fields(&wrong, 15);
    tlv_put(&wrong, T_AUTH_VERIFY, av, sizeof av);
    two[1] = &wrong;
    exchange("final matching AV", fixture_user, two, 2, 2, 2, 0, true);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 2);
    fields(&wrong, 15);
    tlv_put(&wrong, T_AUTH_VERIFY, wrong_av, sizeof wrong_av);
    exchange("final AV mismatch rejected", fixture_user, two, 2, 2, 2, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 2);
    fields(&wrong, 15);
    wrong.data[IWAN_HDR_LEN] ^= 1;
    exchange("final signature mismatch rejected", fixture_user, two, 2, 2, 2, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 0);
    fields(&wrong, 15);
    exchange("final zero token rejected", fixture_user, two, 2, 2, 2, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 2);
    fields(&wrong, 15);
    buf_put_u8(&wrong, T_IP);
    exchange("final truncated TLV rejected", fixture_user, two, 2, 2, 2, 0, false);
    buf_free(&wrong);

    one[0] = &wrong;
    begin(&wrong, PT_OPEN_ACK, 1);
    echo_fields(&wrong, true, false);
    exchange("different username", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 1);
    echo_fields(&wrong, false, true);
    exchange("different nonce", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 1);
    tlv_put(&wrong, T_USERNAME, fixture_user, (uint8_t)(sizeof fixture_user - 1));
    tlv_put(&wrong, T_AUTH_VERIFY, av, 3);
    exchange("short echo AV", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 1);
    tlv_put(&wrong, T_USERNAME, fixture_user, (uint8_t)(sizeof fixture_user - 1));
    exchange("username only", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 1);
    tlv_put(&wrong, T_AUTH_VERIFY, av, sizeof av);
    exchange("AV only", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 1);
    echo_fields(&wrong, false, false);
    tlv_put(&wrong, T_USERNAME, fixture_user, (uint8_t)(sizeof fixture_user - 1));
    exchange("duplicate username", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 1);
    echo_fields(&wrong, false, false);
    tlv_put(&wrong, T_AUTH_VERIFY, av, sizeof av);
    exchange("duplicate AV", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 1);
    echo_fields(&wrong, false, false);
    tlv_put(&wrong, 0x70, NULL, 0);
    exchange("additional TLV", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 1);
    echo_fields(&wrong, false, false);
    tlv_put(&wrong, T_IP, fixture_ip, sizeof fixture_ip);
    exchange("echo with partial configuration", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 1);
    echo_fields(&wrong, false, false);
    buf_put_u8(&wrong, T_IP);
    exchange("truncated initial echo", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 1);
    echo_fields(&wrong, false, false);
    wrong.data[IWAN_HDR_LEN] ^= 1;
    exchange("initial signature mismatch", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);
    begin(&wrong, PT_OPEN_ACK, 0);
    echo_fields(&wrong, false, false);
    exchange("initial zero token", fixture_user, one, 1, 1, 0, 0, false);
    buf_free(&wrong);

    buf_free(&reject);
    buf_free(&partial);
    buf_free(&echo);
    buf_free(&complete);
}

int main(void)
{
    buf_t b;

    begin(&b, PT_OPEN_ACK, 1);
    fields(&b, 15);
    check(&b, "complete ACK without optional AV", NULL);
    begin(&b, PT_OPEN_ACK, 1);
    fields(&b, 15);
    tlv_put(&b, T_AUTH_VERIFY, av, sizeof av);
    check(&b, "complete ACK with matching AV", NULL);
    begin(&b, PT_OPEN_ACK, 1);
    check(&b, "all fields missing",
          "ACK missing mandatory TLVs: ip gw dns mtu (ACK len=24B, AUTH_VERIFY=not-seen, TLVs(type/len)=none)");
    begin(&b, PT_OPEN_ACK, 1);
    fields(&b, 14);
    check(&b, "missing ip",
          "ACK missing mandatory TLVs: ip (ACK len=40B, AUTH_VERIFY=not-seen, TLVs(type/len)=06/6 05/6 03/4)");
    begin(&b, PT_OPEN_ACK, 1);
    fields(&b, 13);
    check(&b, "missing gw",
          "ACK missing mandatory TLVs: gw (ACK len=40B, AUTH_VERIFY=not-seen, TLVs(type/len)=04/6 05/6 03/4)");
    begin(&b, PT_OPEN_ACK, 1);
    fields(&b, 11);
    check(&b, "missing dns",
          "ACK missing mandatory TLVs: dns (ACK len=40B, AUTH_VERIFY=not-seen, TLVs(type/len)=04/6 06/6 03/4)");
    begin(&b, PT_OPEN_ACK, 1);
    fields(&b, 7);
    tlv_put(&b, T_AUTH_VERIFY, av, sizeof av);
    check(&b, "missing mtu with AV",
          "ACK missing mandatory TLVs: mtu (ACK len=48B, AUTH_VERIFY=seen, TLVs(type/len)=04/6 06/6 05/6 0f/6)");
    begin(&b, PT_OPEN_ACK, 1);
    tlv_put(&b, T_IP, fixture_ip, 3);
    fields(&b, 14);
    check(&b, "short ip before other fields",
          "short TLV (ACK len=45B, AUTH_VERIFY=not-seen, TLVs(type/len)=04/5 06/6 05/6 03/4)");
    begin(&b, PT_OPEN_ACK, 1);
    tlv_put(&b, T_AUTH_VERIFY, av, 3);
    fields(&b, 15);
    check(&b, "wrong AV length before other fields",
          "AV wrong len (ACK len=51B, AUTH_VERIFY=seen, TLVs(type/len)=0f/5 04/6 06/6 05/6 03/4)");
    begin(&b, PT_OPEN_ACK, 1);
    tlv_put(&b, T_AUTH_VERIFY, wrong_av, sizeof wrong_av);
    fields(&b, 15);
    check(&b, "wrong AV before other fields",
          "AV mismatch (ACK len=52B, AUTH_VERIFY=seen, TLVs(type/len)=0f/6 04/6 06/6 05/6 03/4)");
    begin(&b, PT_OPEN_ACK, 1);
    fields(&b, 15);
    tlv_put(&b, T_AUTH_VERIFY, wrong_av, sizeof wrong_av);
    check(&b, "wrong AV after all fields",
          "AV mismatch (ACK len=52B, AUTH_VERIFY=seen, TLVs(type/len)=04/6 06/6 05/6 03/4 0f/6)");
    begin(&b, PT_OPEN_ACK, 1);
    fields(&b, 15);
    buf_put_u8(&b, T_AUTH_VERIFY);
    buf_put_u8(&b, 6);
    check(&b, "truncated value",
          "malformed TLVs (ACK len=48B, AUTH_VERIFY=seen, TLVs(type/len)=04/6 06/6 05/6 03/4 0f/6; incomplete TLV envelope)");
    begin(&b, PT_OPEN_ACK, 1);
    buf_put_u8(&b, T_IP);
    buf_put_u8(&b, 1);
    check(&b, "invalid TLV length",
          "malformed TLVs (ACK len=26B, AUTH_VERIFY=not-seen, TLVs(type/len)=04/1; incomplete TLV envelope)");
    begin(&b, PT_OPEN_ACK, 1);
    buf_put_u8(&b, T_IP);
    check(&b, "truncated header",
          "malformed TLVs (ACK len=25B, AUTH_VERIFY=not-seen, TLVs(type/len)=none; incomplete TLV envelope)");
    begin(&b, PT_OPEN_ACK, 1);
    for (unsigned i = 0; i < 15; ++i)
        tlv_put(&b, 0x70, NULL, 0);
    buf_put_u8(&b, 0x70);
    check(&b, "bounded full trace",
          "malformed TLVs (ACK len=55B, AUTH_VERIFY=not-seen, TLVs(type/len)=70/2 70/2 70/2 70/2 70/2 70/2 70/2 70/2 70/2 70/2 70/2 70/2 70/2 70/2 70/2; incomplete TLV envelope)");
    begin(&b, PT_OPEN_ACK, 1);
    for (unsigned i = 0; i < 16; ++i)
        tlv_put(&b, 0x70, NULL, 0);
    check(&b, "original size guard", "oversized ACK (len=56B)");
    begin(&b, PT_OPEN_ACK, 1);
    fields(&b, 15);
    b.data[IWAN_HDR_LEN] ^= 1;
    check(&b, "original signature guard", "bad sig");
    begin(&b, PT_OPEN_ACK, 0);
    fields(&b, 15);
    check(&b, "original token guard", "degenerate zero token");
    begin(&b, PT_OPEN_ACK, 1);
    b.len = IWAN_CTRL_LEN - 1;
    check(&b, "original header guard", "too short");
    begin(&b, PT_ECHO_RES, 1);
    tlv_put(&b, 0x70, wrong_av, sizeof wrong_av);
    check(&b, "unexpected type does not dump values",
          "unexpected type 0x16 len=30B");
    begin(&b, PT_OPEN_REJECT, 1);
    tlv_put(&b, T_ERR_MSG, "fixture", 7);
    check(&b, "legitimate reject reason unchanged", "OPEN_REJECT: fixture");

    negotiation_tests();
    printf("ACK diagnostics and OIDC exchange: %u/%u PASS\n", tests - failures, tests);
    return failures != 0;
}
