#ifndef IWAN_AUTH_H
#define IWAN_AUTH_H

#include <stdbool.h>
#include <stdint.h>
#include "common.h"

typedef struct {
    uint16_t sid;
    uint32_t tok;
    char     tun[16];
    char     gw[16];
    char     dns[16];
    uint16_t mtu;
    uint8_t  enc;   /* data-plane encryption flag from OPEN_ACK T_ENCRYPT (R23-F2) */
} AuthResult;

/* build OPEN packet (appends to out). Returns 0 on success, -1 when the
 * username exceeds 255 bytes (it would corrupt the TLV framing). */
int build_open(buf_t *out, const char *user, const uint8_t ct[16],
               uint16_t mtu, uint8_t enc, uint32_t nonce);

/* connected IPv4 UDP socket with recv timeout. Returns fd or -1. */
int udp_connect(const char *host, uint16_t port, int timeout_ms);

/* derive the 16-byte encrypted password (uses ct_pass_hex if given).
 * Returns 0 on success, -1 when ct_pass_hex is malformed (not exactly
 * 32 hex digits after an optional 0x prefix). */
int get_ct(const char *user, const char *pass, const char *ct_pass_hex,
           uint8_t out[16]);
int get_ct_salted(const char *user, const char *pass, const char *ct_pass_hex,
                  const char *salt, uint8_t out[16]);

/* full OPEN/ACK handshake with retries. Returns fd (>=0) and fills r, or -1. */
enum do_auth_style {
    DO_AUTH_AUTH = 0, /* iwan-client auth: "[i] -> OPEN (61B) nonce=...", "  err:", "  timeout:" */
    DO_AUTH_PUMP = 1, /* iwan-client socks/proxy: "[i] -> OPEN", "[i] invalid reply:", "[i] timeout:" */
    DO_AUTH_OIDC = 2, /* iwan-client-oidc: no OPEN line, "  [i] err:", "  [i] timeout:" */
};
int do_auth(const char *server, uint16_t port, const uint8_t *open_pkt, size_t open_len,
            uint32_t nonce, int style, AuthResult *r);
/* OIDC-only negotiation: user is the nonempty username in the original
 * build_open packet. A verified echo may request a second, complete ACK. */
int do_auth_oidc(const char *server, uint16_t port, const uint8_t *open_pkt,
                 size_t open_len, uint32_t nonce, const char *user, AuthResult *r);

#endif
