/*
 * Host tests for the control-plane framing.
 *
 * Two kinds of check here. Structural ones pin the exact byte layout the server
 * expects (an off-by-one in TLV lengths makes every OPEN fail authentication, and
 * the server never says why). Vector ones parse an OPEN_ACK captured from the
 * deployment, which is the only way to know the parser agrees with a real peer.
 */

#include <stdio.h>
#include <string.h>

#include "iwan_nt_session.h"

static int Failures = 0;
static int Checks = 0;

static void
Check(
    const char *Name,
    int Condition
    )
{
    Checks++;
    if (!Condition) {
        printf("FAIL %s\n", Name);
        Failures++;
    }
}

static void
CheckBytes(
    const char *Name,
    const uint8_t *Actual,
    const uint8_t *Expected,
    size_t Length
    )
{
    Checks++;
    if (memcmp(Actual, Expected, Length) != 0) {
        size_t index;

        printf("FAIL %s: got ", Name);
        for (index = 0; index < Length; index++) {
            printf("%02x", Actual[index]);
        }
        printf(", expected ");
        for (index = 0; index < Length; index++) {
            printf("%02x", Expected[index]);
        }
        printf("\n");
        Failures++;
    }
}

/*
 * OPEN_ACK captured from the deployment. The identifiers are network order, so
 * 00 09 is sid 9 and e4 97 77 30 is token 0xe4977730, exactly as the server writes
 * readings 9 and 0xe4977730. The reference client loads both without a byte swap.
 */
static const uint8_t RealAck[] = {
    0x12, 0x01, 0x00, 0x09, 0xe4, 0x97, 0x77, 0x30,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x03, 0x04, 0x05, 0x78,
    0x04, 0x06, 0xc6, 0x12, 0x03, 0xe9,
    0x06, 0x06, 0x64, 0x64, 0x01, 0x01,
    0x05, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x08, 0x03, 0x01
};

static void
TestKey(void)
{
    uint8_t key[8];
    static const uint8_t expected[8] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

    IwanNtSessionKey("tester", "testpass123", key);
    Check("key-not-zero", memcmp(key, expected, sizeof(key)) != 0);

    /* The same inputs must always give the same key; a drifting derivation would
     * silently produce a tunnel that carries ciphertext nobody can read. */
    {
        uint8_t again[8];
        IwanNtSessionKey("tester", "testpass123", again);
        CheckBytes("key-stable", again, key, sizeof(key));
    }
}

static void
TestOpen(void)
{
    static const uint8_t header[8] = { 0x13, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    IWAN_NT_SESSION_OPEN open;
    uint8_t frame[IWAN_NT_SESSION_CONTROL_MAX];
    size_t length = 0;
    IWAN_NT_SESSION_RESULT result;

    open.User = "_rev_m_2";
    open.Password = "testpass123";
    open.Salt = NULL;
    open.Mtu = 1400;
    open.AggregationId = 0;

    result = IwanNtSessionBuildOpen(&open, frame, sizeof(frame), &length);
    Check("open-ok", result == IwanNtSessionOk);
    /* The reference client produces 59 bytes for an 8-character user. */
    /* 24 prefix + 4 mtu + 10 user + 18 password + 3 encrypt = 59. */
    Check("open-length", length == 59u);
    CheckBytes("open-header", frame, header, sizeof(header));
    CheckBytes("open-mtu-tlv", frame + 24u, (const uint8_t *)"\x03\x04\x05\x78", 4u);
    CheckBytes("open-user-tlv", frame + 28u, (const uint8_t *)"\x01\x0a_rev_m_2", 10u);
    CheckBytes("open-password-tlv", frame + 38u, (const uint8_t *)"\x02\x12", 2u);
    CheckBytes("open-encrypt-tlv", frame + 56u, (const uint8_t *)"\x08\x03\x01", 3u);

    /* Capacity must be honoured rather than overrun. */
    result = IwanNtSessionBuildOpen(&open, frame, 40u, &length);
    Check("open-too-large", result == IwanNtSessionTooLarge);

    /* NULL inputs are a caller bug, not a crash. */
    result = IwanNtSessionBuildOpen(NULL, frame, sizeof(frame), &length);
    Check("open-null", result == IwanNtSessionBadArgument);

    /*
     * The whole frame, byte for byte, against a vector built outside this code:
     * python hashlib for the signature (md5 of the header followed by "mw") and
     * the password key (md5 of "mw" + user), then openssl enc -aes-128-ecb for the
     * password block. A builder and its test that both come from the same
     * assumption agree even when both are wrong; this one cannot.
     */
    {
        static const uint8_t expected[] = {
            0x13, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36, 0x01, 0x68, 0x0d,
            0xe3, 0xa6, 0xb3, 0xdd, 0x33, 0x6a, 0xc5, 0x57, 0xc8, 0x7b, 0x50, 0x1b,
            0x03, 0x04, 0x05, 0x78, 0x01, 0x0a, 0x5f, 0x72, 0x65, 0x76, 0x5f, 0x6d,
            0x5f, 0x32, 0x02, 0x12, 0x29, 0xc3, 0x36, 0x81, 0xe8, 0xc0, 0xd8, 0xa1,
            0xd9, 0xca, 0x02, 0x74, 0x62, 0x78, 0x22, 0xa0, 0x08, 0x03, 0x01,
        };
        IWAN_NT_SESSION_OPEN wire;
        uint8_t built[128];
        size_t builtLength = 0u;

        wire.User = "_rev_m_2";
        wire.Password = "testpass123";
        wire.Salt = NULL;
        wire.Mtu = 1400u;
        /* AggregationId 0 is part of what this vector pins: appending the
         * optional TLV would change every byte count in it. */
        wire.AggregationId = 0;
        result = IwanNtSessionBuildOpen(&wire, built, sizeof(built), &builtLength);
        Check("wire-ok", result == IwanNtSessionOk);
        Check("wire-length", builtLength == sizeof(expected));
        CheckBytes("wire-bytes", built, expected, sizeof(expected));
    }

    /*
     * Salted form: the current controller sends a per-line salt in /m/config and
     * the server folds it into the OPEN key material (md5("mw" + user + salt)).
     * Built outside this code the same way as the vector above.
     */
    {
        static const uint8_t expected_salted[] = {
            0x13, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36, 0x01, 0x68, 0x0d,
            0xe3, 0xa6, 0xb3, 0xdd, 0x33, 0x6a, 0xc5, 0x57, 0xc8, 0x7b, 0x50, 0x1b,
            0x03, 0x04, 0x05, 0x78, 0x01, 0x0a, 0x5f, 0x72, 0x65, 0x76, 0x5f, 0x6d,
            0x5f, 0x32, 0x02, 0x12, 0x87, 0xa4, 0x84, 0xdf, 0x9f, 0x85, 0x40, 0xd5,
            0xd9, 0xa3, 0xa9, 0x2b, 0xc4, 0x22, 0x3b, 0x2b, 0x08, 0x03, 0x01,
        };
        IWAN_NT_SESSION_OPEN salted;
        uint8_t built[128];
        size_t builtLength = 0u;

        salted.User = "_rev_m_2";
        salted.Password = "testpass123";
        salted.Salt = "X8LKultXNQL4h9ntism9tE40";
        salted.Mtu = 1400u;
        salted.AggregationId = 0;
        result = IwanNtSessionBuildOpen(&salted, built, sizeof(built), &builtLength);
        Check("salted-ok", result == IwanNtSessionOk);
        Check("salted-length", builtLength == sizeof(expected_salted));
        CheckBytes("salted-bytes", built, expected_salted, sizeof(expected_salted));
    }
}

/*
 * Walk the TLVs that follow the 24-byte prefix. Returns the number found, or 0
 * when the frame does not end exactly on a TLV boundary.
 */
static size_t
TlvTypes(
    const uint8_t *Frame,
    size_t Length,
    uint8_t *Types,
    uint8_t *Lengths,
    size_t Capacity
    )
{
    size_t offset = IWAN_NT_SESSION_PREFIX;
    size_t count = 0u;

    while (offset + 2u <= Length && count < Capacity) {
        uint8_t tlvLength = Frame[offset + 1u];

        if (tlvLength < 2u || tlvLength > Length - offset) {
            return 0u;
        }
        Types[count] = Frame[offset];
        Lengths[count] = tlvLength;
        count++;
        offset += tlvLength;
    }
    return (offset == Length) ? count : 0u;
}

/*
 * The optional aggregation TLV (0x11, T_AGG_ID).
 *
 * Two properties matter more than the bytes themselves:
 *
 *   - a zero id emits nothing, so a profile that does not aggregate produces
 *     byte for byte what it produced before the field existed (the wire vector
 *     in TestOpen pins that with AggregationId = 0 spelled out);
 *   - a non-zero id lands immediately after ENCRYPT as a 4-byte big-endian
 *     value, and the capacity guard charges exactly its six bytes, so a buffer
 *     sized for the zero case is refused rather than overrun.
 *
 * This TLV must never reach the reference deployment: it answers an OPEN with
 * an unknown TLV with a minimal ACK (sid 0) and no session. The builder is
 * therefore gated on a value the caller has to set on purpose.
 */
static void
TestOpenAggregation(void)
{
    static const uint8_t plainEncrypt[3] = { 0x08, 0x03, 0x01 };
    IWAN_NT_SESSION_OPEN open;
    IWAN_NT_SESSION_OPEN aggregated;
    uint8_t plain[IWAN_NT_SESSION_CONTROL_MAX];
    uint8_t withAgg[IWAN_NT_SESSION_CONTROL_MAX];
    size_t plainLength = 0u;
    size_t withAggLength = 0u;
    IWAN_NT_SESSION_RESULT result;

    open.User = "_rev_m_2";
    open.Password = "testpass123";
    open.Salt = NULL;
    open.Mtu = 1400;
    open.AggregationId = 0;
    aggregated = open;
    aggregated.AggregationId = 0x01020304u;

    result = IwanNtSessionBuildOpen(&open, plain, sizeof(plain), &plainLength);
    Check("agg-zero-ok", result == IwanNtSessionOk);
    Check("agg-zero-length", plainLength == 59u);
    CheckBytes("agg-zero-tail", plain + 56u, plainEncrypt, sizeof(plainEncrypt));

    result = IwanNtSessionBuildOpen(&aggregated, withAgg, sizeof(withAgg),
                                    &withAggLength);
    Check("agg-ok", result == IwanNtSessionOk);
    /* 59 + 2 TLV header + 4 value. */
    Check("agg-length", withAggLength == 65u);
    /* Everything up to the new TLV is untouched: the signature covers only the
     * header, and the TLVs ahead of it keep their bytes and offsets. */
    CheckBytes("agg-prefix", withAgg, plain, 59u);
    CheckBytes("agg-encrypt", withAgg + 56u, plainEncrypt,
               sizeof(plainEncrypt));
    /* Type 0x11, length byte 6 (it counts its own two bytes), value BE. */
    CheckBytes("agg-tlv", withAgg + 59u,
               (const uint8_t *)"\x11\x06\x01\x02\x03\x04", 6u);

    /* The declared order is MTU, USER, PASSWORD, ENCRYPT, then AGG_ID. Walking
     * the TLVs keeps that from resting on the hard-coded offsets alone. */
    {
        static const uint8_t expectedTypes[] =
            { 0x03u, 0x01u, 0x02u, 0x08u, 0x11u };
        uint8_t types[8];
        uint8_t lengths[8];
        size_t count;

        count = TlvTypes(withAgg, withAggLength, types, lengths, 8u);
        Check("agg-tlv-count", count == 5u);
        Check("agg-tlv-order", count == 5u &&
              memcmp(types, expectedTypes, sizeof(expectedTypes)) == 0);
        Check("agg-tlv-lengths", count == 5u && lengths[4] == 6u);
    }

    /*
     * Capacity: the zero case needs its historical 59 bytes, the aggregate case
     * six more and no less. Each boundary is checked from both sides.
     */
    result = IwanNtSessionBuildOpen(&open, plain, 59u, &plainLength);
    Check("agg-zero-exact-capacity", result == IwanNtSessionOk);
    result = IwanNtSessionBuildOpen(&open, plain, 58u, &plainLength);
    Check("agg-zero-too-large", result == IwanNtSessionTooLarge);

    result = IwanNtSessionBuildOpen(&aggregated, withAgg, 65u, &withAggLength);
    Check("agg-exact-capacity", result == IwanNtSessionOk);
    result = IwanNtSessionBuildOpen(&aggregated, withAgg, 64u, &withAggLength);
    Check("agg-too-large", result == IwanNtSessionTooLarge);
    /* A buffer that is enough for the zero case is not enough for this one. */
    result = IwanNtSessionBuildOpen(&aggregated, withAgg, 59u, &withAggLength);
    Check("agg-legacy-capacity-rejected", result == IwanNtSessionTooLarge);

    /* The salt changes the password block, not the TLV order or the offset. */
    {
        IWAN_NT_SESSION_OPEN salted;

        salted.User = "_rev_m_2";
        salted.Password = "testpass123";
        salted.Salt = "X8LKultXNQL4h9ntism9tE40";
        salted.Mtu = 1400;
        salted.AggregationId = 0x01020304u;
        result = IwanNtSessionBuildOpen(&salted, withAgg, sizeof(withAgg),
                                        &withAggLength);
        Check("agg-salted-ok", result == IwanNtSessionOk);
        Check("agg-salted-length", withAggLength == 65u);
        CheckBytes("agg-salted-tlv", withAgg + 59u,
                   (const uint8_t *)"\x11\x06\x01\x02\x03\x04", 6u);
    }
}

static void
TestParseAck(void)
{
    IWAN_NT_SESSION_ACK ack;
    IWAN_NT_SESSION_RESULT result;
    uint8_t frame[sizeof(RealAck)];

    /*
     * The recorded bytes carry a placeholder signature, so sign the copy the
     * way the peer would. What this block tests is the payload parse; the
     * signature itself is covered right below.
     */
    result = IwanNtSessionParseAck(RealAck, sizeof(RealAck), &ack);
    Check("ack-unsigned-rejected", result == IwanNtSessionBadSignature);

    memcpy(frame, RealAck, sizeof(frame));
    IwanNtSessionSignFrame(frame);
    result = IwanNtSessionParseAck(frame, sizeof(frame), &ack);
    Check("ack-ok", result == IwanNtSessionOk);
    Check("ack-sid", ack.Sid == 0x0009u);
    Check("ack-token", ack.Token == 0xe4977730u);
    Check("ack-mtu", ack.Mtu == 1400u);
    Check("ack-encrypted", ack.Encrypted == 1u);
    Check("ack-has-address", ack.HasAddress == 1);
    CheckBytes("ack-address", ack.Address, (const uint8_t *)"\xc6\x12\x03\xe9", 4u);
    Check("ack-has-gateway", ack.HasGateway == 1);
    CheckBytes("ack-gateway", ack.Gateway, (const uint8_t *)"\x64\x64\x01\x01", 4u);

    /*
     * Sign, then change one header byte: the signature covers the eight header
     * bytes plus the constant, so this must fail. Note what it does not cover:
     * the TLVs. The deployed protocol authenticates the header only, so a
     * tampered TLV is accepted here exactly as it is there.
     */
    {
        uint8_t tampered[sizeof(RealAck)];

        memcpy(tampered, RealAck, sizeof(tampered));
        IwanNtSessionSignFrame(tampered);
        tampered[3] = (uint8_t)(tampered[3] ^ 0xFFu);
        result = IwanNtSessionParseAck(tampered, sizeof(tampered), &ack);
        Check("ack-tampered-rejected", result == IwanNtSessionBadSignature);
    }

    /* A truncated frame must be rejected before any TLV is read. */
    result = IwanNtSessionParseAck(frame, 12u, &ack);
    Check("ack-short", result == IwanNtSessionShortFrame);

    /* Wrong frame type: an ECHO response is not an ACK. */
    frame[0] = 0x16;
    IwanNtSessionSignFrame(frame);
    result = IwanNtSessionParseAck(frame, sizeof(frame), &ack);
    Check("ack-wrong-type", result == IwanNtSessionWrongType);

    /* A TLV whose length runs past the buffer must not be trusted. */
    memcpy(frame, RealAck, sizeof(frame));
    frame[24u + 1u] = 0x40;
    IwanNtSessionSignFrame(frame);
    result = IwanNtSessionParseAck(frame, sizeof(frame), &ack);
    Check("ack-bad-tlv", result == IwanNtSessionBadTlv);
}

static void
TestEcho(void)
{
    uint8_t frame[IWAN_NT_SESSION_ECHO_LEN];
    size_t length = 0;
    IWAN_NT_SESSION_RESULT result;

    result = IwanNtSessionBuildEchoRequest(9u, 0xe4977730u, 0x1122334455667788ull,
                                          frame, sizeof(frame), &length);
    Check("echo-ok", result == IwanNtSessionOk);
    Check("echo-length", length == IWAN_NT_SESSION_ECHO_LEN);
    CheckBytes("echo-header", frame, (const uint8_t *)"\x15\x00\x00\x09\xe4\x97\x77\x30", 8u);
    /* The tick is host order, i.e. little endian on every platform this runs on. */
    CheckBytes("echo-tick", frame + 24u, (const uint8_t *)"\x88\x77\x66\x55\x44\x33\x22\x11", 8u);
    CheckBytes("echo-cur", frame + 32u, (const uint8_t *)"\x00\x00\x00\x00", 4u);
    CheckBytes("echo-min", frame + 36u, (const uint8_t *)"\x40\x4b\x4c\x00", 4u);
    CheckBytes("echo-max", frame + 40u, (const uint8_t *)"\x00\x00\x00\x00", 4u);
    CheckBytes("echo-sdrt", frame + 48u, (const uint8_t *)"SDRT", 4u);
    CheckBytes("echo-tail", frame + 52u, (const uint8_t *)"\x00\x00\x00\x00\x00\x00\x00\x00", 8u);

    result = IwanNtSessionBuildEchoRequest(9u, 1u, 0u, frame, 40u, &length);
    Check("echo-too-large", result == IwanNtSessionTooLarge);
}

static void
TestEchoResponse(void)
{
    uint8_t frame[IWAN_NT_SESSION_ECHO_LEN];
    IWAN_NT_SESSION_ECHO echo;
    IWAN_NT_SESSION_RESULT result;
    size_t length = 0;

    /* A response is the request echoed back with the type and delays filled in. */
    result = IwanNtSessionBuildEchoRequest(9u, 0xe4977730u, 0x1122334455667788ull,
                                          frame, sizeof(frame), &length);
    Check("echo-resp-build", result == IwanNtSessionOk);
    frame[0] = 0x16;
    /* The delay words are little-endian (protocol.md section 8), unlike the header. */
    frame[32] = 0x40;
    frame[33] = 0x1f;
    frame[34] = 0x00;
    frame[35] = 0x00;   /* 8000 us */
    frame[36] = 0xac;
    frame[37] = 0x0d;
    frame[38] = 0x00;
    frame[39] = 0x00;   /* 3500 us */
    frame[40] = 0x10;
    frame[41] = 0x27;
    frame[42] = 0x00;
    frame[43] = 0x00;   /* 10000 us */

    result = IwanNtSessionParseEchoResponse(frame, length, &echo);
    Check("echo-resp-ok", result == IwanNtSessionOk);
    Check("echo-resp-sid", echo.Sid == 9u);
    Check("echo-resp-token", echo.Token == 0xe4977730u);
    Check("echo-resp-tick", echo.Tick == 0x1122334455667788ull);
    Check("echo-resp-current", echo.Current == 8000u);
    Check("echo-resp-minimum", echo.Minimum == 3500u);
    Check("echo-resp-maximum", echo.Maximum == 10000u);

    Check("echo-resp-short", IwanNtSessionParseEchoResponse(frame, 40u, &echo) ==
                                 IwanNtSessionShortFrame);

    /* Routing helper: an unknown type must not be mistaken for a known one. */
    Check("type-open", IwanNtSessionType(frame, length) == 0x16u);
    Check("type-null", IwanNtSessionType(NULL, 0u) == 0u);
}

int
main(void)
{
    TestKey();
    TestOpen();
    TestOpenAggregation();
    TestParseAck();
    TestEcho();
    TestEchoResponse();

    if (Failures != 0) {
        printf("session: %d failures\n", Failures);
        return 1;
    }
    printf("session: %d checks, 0 failures\n", Checks);
    return 0;
}
