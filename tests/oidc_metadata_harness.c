/* Offline OIDC metadata compatibility fixture. Compile the actual fetch,
 * connect and CLI TUs with external login/controller/credential-recovery,
 * session I/O and privileged TUN operations replaced by synthetic stubs.
 * No authenticating server, network traffic or machine configuration. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <direct.h>
#else
#include <unistd.h>
#include <sys/stat.h>
#endif
#include "common.h"
#include "auth.h"
#include "cli_common.h"
#include "crypto.h"
#include "gcm.h"
#include "oidc.h"
#include "oidc_pwsecret.h"
#include "protocol.h"
#include "proxy.h"
#include "relay_proxy.h"
#include "tun.h"
#include "util.h"

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "FAIL: %s (line %d)\n", #c, __LINE__); abort(); } } while (0)

static const char *const names[] = {"fixture-empty", "fixture-salted",
                                    "fixture-absent", "fixture-low"};
static const char *const hosts[] = {"line1.invalid", "line2.invalid",
                                    "line3.invalid", "line4.invalid"};
static const char *const users[] = {"user-a", "user-b", "user-c", "user-d"};
static const char *const salts[] = {"", "metadata-b", NULL, "metadata-d"};
static const char response[] =
    "{\"serverlist\":{\"serverlist\":["
    "{\"name\":\"fixture-empty\",\"serverName\":\"line1.invalid\",\"serverPort\":6101,"
    "\"userName\":\"user-a\",\"passWord\":\"fixture\",\"salt\":\"\",\"mtu\":1280},"
    "{\"name\":\"fixture-salted\",\"serverName\":\"line2.invalid\",\"serverPort\":6102,"
    "\"userName\":\"user-b\",\"passWord\":\"fixture\",\"salt\":\"metadata-b\",\"mtu\":1500},"
    "{\"name\":\"fixture-absent\",\"serverName\":\"line3.invalid\",\"serverPort\":6103,"
    "\"userName\":\"user-c\",\"passWord\":\"fixture\",\"mtu\":65536},"
    "{\"name\":\"fixture-low\",\"serverName\":\"line4.invalid\",\"serverPort\":6104,"
    "\"userName\":\"user-d\",\"passWord\":\"fixture\",\"salt\":\"metadata-d\",\"mtu\":576}"
    "]}}";
static unsigned posts, auth_calls, pump_calls, socks_calls;
static unsigned selected;
static uint16_t expected_mtu;
static bool fail_auth;

static void test_login(char **kp, char **user)
{
    *kp = xstrdup("fixture-login");
    *user = xstrdup("fixture-user");
}
static int test_post(const char *path, const char *body, const char *kp, char **out)
{
    (void)body; (void)kp;
    static const char *const order[] = {"/m/auth", "/m/keepalive", "/m/config"};
    CHECK(posts < 3 && strcmp(path, order[posts]) == 0);
    *out = xstrdup(++posts == 3 ? response : "{}");
    return 200;
}
static char *test_password(const char *s, const char *a, const char *b, const char *c)
{
    (void)s; (void)a; (void)b; (void)c;
    return xstrdup("fixture-password");
}
static char *test_secret(const char *s, const char *a, const char *b)
{
    (void)s; (void)a; (void)b;
    return xstrdup("fixture-password");
}

#define oidc_login test_login
#define oidc_ctrl_post test_post
#define decrypt_password test_password
#define oidc_wrap_password test_secret
#include "../src/oidc/oidc_config.c"
#undef oidc_wrap_password
#undef decrypt_password
#undef oidc_ctrl_post
#undef oidc_login

static bool test_host(const char *host, char *err, size_t len)
{
    (void)err; (void)len;
    CHECK(strcmp(host, hosts[selected]) == 0);
    return true;
}
static void test_gateway(const char *host, const char *gw)
{
    CHECK(strcmp(host, hosts[selected]) == 0 && strcmp(gw, "198.18.0.1") == 0);
}
static int test_auth(const char *user, const char *pass, const char *ct,
                     const char *salt, uint16_t mtu, const char *host,
                     uint16_t port, int style, AuthResult *res)
{
    CHECK(strcmp(user, users[selected]) == 0 && strcmp(pass, "fixture-password") == 0);
    CHECK(ct == NULL && mtu == expected_mtu && style == DO_AUTH_OIDC);
    CHECK(strcmp(host, hosts[selected]) == 0 && port == 6101 + selected);
    CHECK((!salt && !salts[selected]) ||
          (salt && salts[selected] && strcmp(salt, salts[selected]) == 0));
    ++auth_calls;
    if (fail_auth) return -3;
    memset(res, 0, sizeof *res);
    snprintf(res->tun, sizeof res->tun, "198.18.0.2");
    snprintf(res->gw, sizeof res->gw, "198.18.0.1");
    snprintf(res->dns, sizeof res->dns, "198.18.0.1");
    res->sid = 1; res->tok = 2;
    res->mtu = 1500;  /* deliberately above the local cap */
    return 100 + (int)auth_calls;
}
static int test_tun(const char *name) { (void)name; return 90; }
static void test_tun_nb(int fd) { CHECK(fd == 90); }
static void test_tun_close(int fd) { CHECK(fd == 90); }
static int test_close(int fd) { CHECK(fd >= 101); return 0; }
#ifdef _WIN32
static int test_nb(int fd, bool enabled) { CHECK(fd >= 101 && enabled); return 0; }
#endif
static void test_sleep(unsigned ms) { CHECK(ms == 1000 || ms == 3000); }
static void test_relay_stop(struct RelayProxy *rp) { CHECK(!rp); }
static int test_pump(int tun, const char *name, int fd, const uint8_t sk[8],
                     uint16_t sid, uint32_t tok, uint8_t enc,
                     const char *host, const slist_t *v4, const slist_t *v6,
                     const char *ip, uint16_t mtu)
{
    (void)name; (void)sk; (void)sid; (void)tok; (void)enc; (void)host;
    (void)v4; (void)v6; (void)ip;
    CHECK(tun == 90 && fd >= 101 && mtu == 1500);
    return ++pump_calls == 1 ? 1 : 0;   /* TUN session loss, then stop */
}
static int test_socks(int fd, SocksConfig *cfg)
{
    CHECK(fd >= 101 && cfg->mtu == expected_mtu && cfg->reauth);
    ++socks_calls;
    SocksConfig staged = *cfg;
    int next = -1;
    /* A failed authentication must not try another line/salt. */
    unsigned before = auth_calls;
    fail_auth = true;
    CHECK(cfg->reauth(cfg->reauth_ud, &staged, &next) == -1);
    CHECK(auth_calls == before + 1 && next == -1 && staged.mtu == expected_mtu);
    fail_auth = false;
    /* Invoke the actual OIDC re-auth callback on synthetic carrier. */
    CHECK(cfg->reauth(cfg->reauth_ud, &staged, &next) == 0);
    CHECK(next > fd && staged.mtu == expected_mtu);
    return 0;
}

#define oidc_unwrap_password test_secret
#define decrypt_password test_password
#define authenticate_ex_salted test_auth
#define check_server_ip test_host
#define check_gw_server test_gateway
#define open_tun test_tun
#define set_nonblock test_tun_nb
#define tun_close test_tun_close
#define port_close test_close
#ifdef _WIN32
#define port_set_nonblock test_nb
#endif
#define port_sleep_ms test_sleep
#define relay_proxy_stop test_relay_stop
#define run_pump test_pump
#define run_socks test_socks
#include "../src/oidc/oidc_connect.c"
#undef run_socks
#undef run_pump
#undef relay_proxy_stop
#undef port_sleep_ms
#ifdef _WIN32
#undef port_set_nonblock
#endif
#undef port_close
#undef tun_close
#undef set_nonblock
#undef open_tun
#undef check_gw_server
#undef check_server_ip
#undef authenticate_ex_salted
#undef decrypt_password
#undef oidc_unwrap_password

/* Exercise the real --all entry point with exactly those mocked external
 * boundaries; no TUN/admin request from this SOCKS-only invocation. */
#define main fixture_cli_main
#include "../src/iwan_client_oidc.c"
#undef main

static void check_crypto_fixture(void)
{
    uint8_t a[16], b[16], c[16];
    CHECK(encrypt_password("fixture-password", "user-b", a) == 0);
    CHECK(encrypt_password_salted("fixture-password", "user-b", "", b) == 0);
    CHECK(encrypt_password_salted("fixture-password", "user-b", NULL, c) == 0);
    CHECK(memcmp(a, b, sizeof a) == 0 && memcmp(a, c, sizeof a) == 0);
    static const uint8_t legacy_expected[] = {0x94, 0xbb, 0xa0, 0xc1, 0xa9, 0x7d, 0x29, 0xad, 0x95, 0xfd, 0x9c, 0xc2, 0x30, 0x94, 0x12, 0xa8};
    CHECK(memcmp(a, legacy_expected, sizeof a) == 0);
    CHECK(get_ct("user-b", "fixture-password", NULL, b) == 0 &&
          memcmp(a, b, sizeof a) == 0);
    /* Independent fixed ordinary reference fixture from the Rust
     * implementation's public algorithm with exclusively synthetic input.
     * No output of credential bytes or actual authentication attempt. */
    static const uint8_t expected[] = {0x53, 0xe5, 0x0a, 0xcb, 0x89, 0x94, 0x47, 0x37, 0xaa, 0xb3, 0xe9, 0x5a, 0xb5, 0x38, 0xa9, 0x8e};
    CHECK(encrypt_password_salted("fixture-password", "user-b", "metadata-b", b) == 0);
    CHECK(memcmp(b, expected, sizeof b) == 0 && memcmp(a, b, sizeof a) != 0);
    CHECK(get_ct_salted("user-b", "fixture-password", NULL, "metadata-b", c) == 0 &&
          memcmp(c, expected, sizeof c) == 0);
    puts("PASS: legacy empty/absent and selected-line ordinary reference fixture");
}

static void exercise(const Config *cf, unsigned line, bool socks, uint16_t mtu)
{
    Opts o = {0};
    o.socks = socks;
    o.socks_mtu = 1380;
    o.socks_listen = socks ? "127.0.0.1:0" : NULL;
    o.tun = "iwan0";
    o.server = names[line];
    selected = line;
    expected_mtu = mtu;
    auth_calls = pump_calls = socks_calls = 0;
    atomic_store(&g_user_stop, false);
    atomic_store(&g_stop, false);
    oidc_connect_server(&o, cf);
    CHECK(auth_calls == (socks ? 3u : 2u) && (socks ? socks_calls == 1 : pump_calls == 2));
}

int main(void)
{
    /* New isolated fixture directory in the current test working dir.
     * Refuse collisions rather than writing any existing config. */
    char dir[128];
#ifdef _WIN32
    snprintf(dir, sizeof dir, "oidc-fixture-%lu", (unsigned long)GetCurrentProcessId());
    CHECK(_mkdir(dir) == 0);
#else
    snprintf(dir, sizeof dir, "oidc-fixture-%ld", (long)getpid());
    CHECK(mkdir(dir, 0700) == 0);
#endif
    char path[160];
    snprintf(path, sizeof path, "%s/servers.json", dir);
    selected = 1;
    expected_mtu = 1380;
    char *argv[] = {(char *)"fixture-cli", (char *)"--all", (char *)"--socks",
                    (char *)"--config-dir", dir, (char *)"--server",
                    (char *)names[1], NULL};
    CHECK(fixture_cli_main(7, argv) == 0 && posts == 3 &&
          auth_calls == 3 && socks_calls == 1);
    puts("PASS: actual --all selects nonempty line and retains metadata for SOCKS reauth");

    Config cf = {0};
    oidc_load_config(path, &cf);
    CHECK(json_arr_len(cf.servers) == 4);
    const uint16_t line_mtu[] = {1280, 1500, 0, 576};
    for (unsigned i = 0; i < 4; i++) {
        Json *s = json_arr_at(cf.servers, i);
        const char *salt;
        uint16_t mtu;
        CHECK(oidc_server_salt(s, &salt) == (i == 2 ? 0 : 1));
        CHECK((!salt && !salts[i]) || (salt && salts[i] && strcmp(salt, salts[i]) == 0));
        CHECK(oidc_server_mtu(s, &mtu) == (i == 2 ? 0 : 1) && mtu == line_mtu[i]);
    }
    puts("PASS: 4-line fetch/save/load preserves empty, absent and nonempty metadata");
    exercise(&cf, 0, false, 1280);
    exercise(&cf, 1, false, 1500);
    exercise(&cf, 2, false, 1380);
    exercise(&cf, 2, true, 1380);
    exercise(&cf, 3, true, 576);
    puts("PASS: reloaded selected-line TUN reconnect and SOCKS reauth retain MTU/salt");

    static const char *const invalid[] = {"{\"mtu\":575}", "{\"mtu\":1501}",
        "{\"mtu\":1380.5}", "{\"mtu\":\"1380\"}", "{\"mtu\":1e100}"};
    for (unsigned i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
        Json *j = json_parse(invalid[i]);
        uint16_t mtu;
        CHECK(j && oidc_server_mtu(j, &mtu) < 0 && mtu == 0);
        json_free(j);
    }
    Json *j = json_parse("{\"salt\":123,\"mtu\":0}");
    const char *salt;
    uint16_t mtu;
    CHECK(j && oidc_server_salt(j, &salt) < 0 && oidc_server_mtu(j, &mtu) == 0);
    json_free(j);
    j = json_parse("{\"mtu\":null,\"salt\":null}");
    CHECK(j && oidc_server_salt(j, &salt) == 0 && !salt &&
          oidc_server_mtu(j, &mtu) == 0 && mtu == 0);
    json_free(j);
    j = json_parse("{}");
    CHECK(j && oidc_server_salt(j, &salt) == 0 && !salt &&
          oidc_server_mtu(j, &mtu) == 0 && mtu == 0);
    json_free(j);
    puts("PASS: optional metadata validation and MTU protocol boundaries");

    check_crypto_fixture();
    oidc_config_free(&cf);
    CHECK(remove(path) == 0);
#ifdef _WIN32
    CHECK(_rmdir(dir) == 0);
#else
    CHECK(rmdir(dir) == 0);
#endif
    return 0;
}
