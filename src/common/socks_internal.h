#ifndef IWAN_SOCKS_INTERNAL_H
#define IWAN_SOCKS_INTERNAL_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

/* struct sockaddr_in comes from common.h -> port.h (netinet/in.h on
 * POSIX, winsock2 on Windows) */
#ifndef _WIN32
#include <netinet/in.h>
#endif

#include "common.h"
#include "tcpstack.h"
#include "socks.h"

#define MAX_FLOWS       256

/* Result of an async DNS lookup, queued for the event loop. */
typedef struct {
    int      flow_id;
    bool     ok;
    uint8_t  af;               /* 4 or 6 */
    uint32_t ip;               /* host-order MSB-first (af == 4) */
    uint8_t  ip6[16];          /* raw bytes (af == 6) */
    uint16_t port;
    unsigned gen;              /* session generation at push time: the
                                * drain side drops entries from a torn-
                                * down session so a stale worker's
                                * result can never reach a new session's
                                * flow (socks.c resets g_next_id) */
} DnsResult;

#include "socks_auth_guard.h"
#include "socks_dns.h"
#include "socks_handshake.h"

/* ---- tunnel DNS (socks_flow.c) ---- */
#define DNS_RESULT_Q_LEN 513    /* DNS result ring size (dns_push/dns_drain).
                                 * The ring treats tl==hd as empty, so a
                                 * size-L ring holds L-1 entries; 513 gives
                                 * 512 usable slots = 2*MAX_FLOWS = the
                                 * worst-case number of in-flight terminal
                                 * pushes (spawn_dns (R33 N1) has no
                                 * spawn-side cap and IPv6 mode spawns TWO
                                 * workers per flow (AAAA + A), so up to 512
                                 * detached workers can each be pushing one
                                 * terminal result — a ring of 512 would
                                 * drop-oldest on the 512th push and strand
                                 * a flow for its full 30s timeout
                                 * (SUMMARY-2 M10); R34-B3-1: LEN-1 = 512
                                 * guarantees every in-flight worker's push
                                 * has a slot.
                                 * 36B per entry (measured sizeof
                                 * DnsResult), 513*36 = 18468B ~ 18KiB */
/* R54-WG4-2 (C1): DNS_WAIT_MAX was 16, but spawn_dns has no spawn-side cap
 * (R33 N1) and a multi-tab / multi-domain browser burst can easily exceed
 * 16 concurrent pending domain CONNECTs; the 17th+ worker then spun in
 * dns_register for up to 2s with no slot and pseudo-failed its flow with
 * rep=4. The wait table is now sized 64 — a conservative subset of the
 * result ring's 512 usable slots (every in-flight worker is guaranteed a
 * push slot by R33-N1/R34-B3-1 regardless). 64 covers a large browser
 * burst with ample headroom while keeping the per-entry cost flat:
 * sizeof(DnsWait) = 288B (domain[256] dominates), so 64 * 288B = 18432B
 * ~= 18KiB static (16 * 288B = 4608B before); every loop over the table
 * (dns_register / dns_sport_in_use / dns_try_handle_response / dns_reset)
 * just scans 64 flat entries, no algorithmic change. Pushing it to the
 * full 512 would quadruple the static table to ~144KiB for no real burst
 * benefit. DNS timeout/retransmit semantics (DNS_TIMEOUT_MS, resends,
 * backoff) are untouched. */
#define DNS_DRAIN_MAX    64     /* results handled per event-loop round
                                 * (synced with DNS_WAIT_MAX so a full
                                 * wait-table burst is drained in one
                                 * round; the ring is 512 so 64 per round
                                 * can never starve a later push) */
#define DNS_WAIT_MAX     64     /* concurrent pending queries */
#define DNS_POLL_MS      250u   /* worker retry/poll interval */
#define DNS_TIMEOUT_MS   1500u  /* query lifetime (registration + 6 x 250ms) */

/* ---- SOCKS5 client flow state machine ---- */
typedef enum {
    ST_GREETING,
    ST_REQUEST,
    ST_RESOLVING,
    ST_CONNECTING,
    ST_ESTABLISHED,
    ST_CLOSING,
} FlowState;

/* One accepted SOCKS5 client connection and its netstack mapping. */
typedef struct Flow_s {
    int      active;
    uint64_t id;               /* monotonically increasing flow id */
    int      fd;               /* local client stream */
    uint32_t peer_ip;          /* client IPv4, network byte order (sin_addr.s_addr) */
    uint16_t peer_port;        /* client port, host order */
    FlowState state;
    buf_t    input;
    buf_t    output;
    int      ns_idx;           /* -1 = none */
    uint16_t lport;
    bool     local_eof;
    uint64_t state_ms;         /* when state last changed */
    uint64_t last_progress_ms; /* last time rxq/output was actually drained
                                * to the client (R07 M-1/M-3 no-progress
                                * watchdog) */
    bool     auth_pending;     /* RFC1929 auth sub-negotiation in progress */
    bool     http_mode;        /* client speaks HTTP proxy, not SOCKS5 */
    bool     http_connect;     /* HTTP mode: CONNECT tunnel (else absolute-URI
                                * forwarding: the whole request is tunneled) */
    size_t   http_scan_off;    /* resume offset for the \r\n\r\n scan so a
                                * trickled (64KB) header is not re-scanned
                                * from byte 0 every round (O(n^2) -> O(n)) */
    bool     rx_paused;        /* uplink backpressure: netstack ring full,
                                * stop registering POLLIN until the next
                                * tick (wait_events reads this) */
    bool     rxq_waiting;      /* netstack->client rxq has pending bytes but
                                * the local socket was not writable: keep
                                * POLLOUT registered so the loop wakes when
                                * the client drains (wait_events reads this) */
#if defined(__linux__)
    uint8_t  err_rounds;       /* R55-SK-1 / R56-002: consecutive event-loop
                                * rounds in which wait_events saw POLLERR/
                                * POLLHUP on this flow's local fd WHILE
                                * output/rxq was still queued. A plain
                                * uint8_t increment (++f->err_rounds, NOT
                                * saturated): an 8-bit wrap could only occur
                                * past 255, unreachable because wait_events
                                * kill-converges once err_rounds exceeds
                                * FLOW_ERR_ROUNDS_MAX = 32 (see socks.c,
                                * which #if defined(__linux__) gates this
                                * whole convergence — R56-001). wait_events
                                * (socks.c) uses it to bound the ERR|HUP
                                * convergence: past FLOW_ERR_ROUNDS_MAX the
                                * client is confirmed dead and the
                                * undeliverable queue is dropped (force-reap
                                * semantic). It only ever grows on a REAL
                                * error — Linux poll never reports these
                                * bits on a half-open socket (R55-SK-1
                                * probe) — so no reset is required;
                                * flow_alloc's memset starts it at 0 and any
                                * future ERR on the same fd is the same
                                * confirmation. */
#endif /* defined(__linux__) */
    uint8_t  target_af;        /* request target family: 0 unknown (domain),
                                * 4 = IPv4, 6 = IPv6 (SOCKS5 reply BND.ADDR
                                * and the reply-format decision) */
    int      dns_pending;      /* outstanding DNS results: >0 while at least
                                * one query may still succeed (2 with tunnel
                                * DNS AAAA+A, 1 with the local fallback);
                                * the flow fails rep=4 only at 0 */
    bool     reply_sent;       /* CONNECT success reply already queued: a
                                * tunnel re-auth that re-establishes this
                                * flow must not send it again */
    /* last requested target, for re-establishing the inner connection on
     * a tunnel re-auth when the server changed our inner IP */
    uint8_t  tgt_af;
    uint32_t tgt_ip4;
    uint8_t  tgt_ip6[16];
    uint16_t tgt_port;
} Flow;

/* ---- shared state between socks.c (server) and socks_flow.c (flows) ---- */
extern Netstack g_ns;
extern Flow *g_flows;          /* fixed MAX_FLOWS array, never NULL-terminated */
extern uint64_t g_next_id;
extern _Atomic int g_dns_evfd; /* -1 = disabled; written by DNS workers (R20 atomic) */
/* R20 (R06 M-3): lock/unlock around the session-global writes in the event loop
 * (g_dns_server_ip4, g_ns.ip/outer_hdr/xor_key) so DNS-worker snapshot reads are
 * race-free. Implemented in socks_flow.c on g_dns_wait_mu. */
void dns_session_lock(void);
void dns_session_unlock(void);
extern _Atomic int g_sockfd;   /* session UDP socket; R20 atomic (DNS-worker readers) */
extern SocksConfig *g_socks_cfg; /* SOCKS5 config (auth_token/allow_remote); set by run_socks */
extern int g_flow_len;         /* active count */
extern int g_flow_end;         /* one past the last active slot, not a count */
extern atomic_bool g_stop;     /* shared stop flag (util.h): SIGINT/SIGTERM */

/* ---- server lifecycle / event loop / VPN framing (socks.c) ---- */
void on_sig(int sig);
void wait_events(int listener, int sockfd, int dns_evfd, int timeout_ms);
void accept_connections(int listener);
void send_vpn_keepalive(int sockfd, const SocksConfig *cfg,
                        uint64_t *last_ka);
/* Internal carrier drain: sockfd must already be configured nonblocking
 * (run_socks and successful re-auth enforce this before publication). */
int  receive_vpn(int sockfd, SocksConfig *cfg);

/* ---- flow lifecycle / SOCKS5 handshake / DNS / port alloc / I/O (socks_flow.c) ---- */
/* gen: the caller's session generation at spawn time. The drain side
 * drops results from a torn-down session (SUMMARY-2 H3): a stale
 * worker that resolves after its session died would otherwise inject
 * an old IP into a new session's same-numbered flow (socks.c resets
 * g_next_id to 1 every session). Callers that push outside a worker
 * (spawn failure paths) pass the current generation. */
void dns_push_g(unsigned gen, int flow_id, bool ok, uint8_t af,
                uint32_t ip, const uint8_t ip6[16], uint16_t port);
int  dns_drain(DnsResult *out, int max);
void spawn_dns(int flow_id, const char *domain, uint16_t port);
void dns_set_server(const char *ip);   /* tunnel DNS resolver (run_socks) */
bool dns_try_handle_response(const uint8_t *pkt, size_t n); /* consume inner DNS replies */
/* DNS worker lifecycle (run_socks): dns_reset() clears state left by a
 * previous session and retires stale workers; dns_stop() makes in-flight
 * workers stop sending before the session socket is closed. */
void dns_reset(void);
void dns_stop(void);
void queue_flow_output(Flow *f, const uint8_t *data, size_t n);
void queue_socks_error(Flow *f, uint8_t rep);
void set_flow_state(Flow *f, FlowState st);
Flow *flow_alloc(struct sockaddr_in *peer);
void flow_free(Flow *f);
#if defined(__linux__) /* R56-001: the only caller is wait_events in
                        * socks.c, whose POLLERR|POLLHUP flow convergence
                        * is itself Linux-gated; non-Linux builds
                        * (Windows/macOS, where ERR/HUP semantics on
                        * half-open sockets differ) stay POLLNVAL-only per
                        * R54-WG4-1 and must not see this symbol. */
/* R55-SK-1: converge a flow whose local client fd poll-reported
 * POLLERR/POLLHUP in wait_events (socks.c). See the definition in
 * socks_flow.c for the full rationale. */
void flow_kill_dead_client(Flow *f);
#endif /* defined(__linux__) */
void open_tcp_connection(Flow *f, uint32_t rip, uint16_t rport);
void open_tcp_connection6(Flow *f, const uint8_t rip6[16], uint16_t rport);
void process_socks_handshake(Flow *f);
/* brute-force auth lockout (socks_flow.c): note a wrong-password
 * failure (success=false) or a successful auth (success=true, clears
 * the source's counter); auth_fail_blocked() decides accept-time drops */
void auth_fail_note(uint32_t ip, bool success);
bool auth_fail_blocked(uint32_t ip);
void handle_dns_results(void);
void update_tcp_states(void);
int64_t next_conn_timeout_ms(void);
void service_local_inputs(Flow *fs);
void service_local_outputs(void);
void reap_flows(void);

#endif
