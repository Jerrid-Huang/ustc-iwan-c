/* Exercise the exact production ACK parser using only in-memory fixtures.
 * No sockets, system configuration, live credentials or network peers.
 * Including the implementation keeps the private parser out of the API. */
#include "../src/common/auth.c"

static const uint32_t fixture_nonce = UINT32_C(0x12345678);
static const uint8_t ip[4] = {192, 0, 2, 17};
static const uint8_t gw[4] = {192, 0, 2, 1};
static const uint8_t dns[4] = {192, 0, 2, 53};
static const uint8_t mtu[2] = {0x05, 0x78};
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
    if (mask & 1u) tlv_put(b, T_IP, ip, sizeof ip);
    if (mask & 2u) tlv_put(b, T_GATEWAY, gw, sizeof gw);
    if (mask & 4u) tlv_put(b, T_DNS, dns, sizeof dns);
    if (mask & 8u) tlv_put(b, T_MTU, mtu, sizeof mtu);
}

static void check(buf_t *b, const char *name, const char *expected)
{
    AuthResult result = {0};
    char err[256] = "";
    bool ok = parse_ack(b->data, b->len, fixture_nonce, &result,
                        err, sizeof err);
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
    tlv_put(&b, T_IP, ip, 3);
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

    printf("ACK diagnostics: %u/%u PASS\n", tests - failures, tests);
    return failures != 0;
}
