/* The real bridge's netif_add() can fail after tearing down the previous
 * netif. Inject that documented failure at the call boundary so the test
 * exercises its actual cleanup and subsequent initialization paths. */
#include <stdbool.h>

#include "lwip/netif.h"

static bool fail_next_add;

void reauth_fail_next_stack(void)
{
    fail_next_add = true;
}

static struct netif *inject_netif_add(struct netif *n, const ip4_addr_t *ip,
                                       const ip4_addr_t *mask, const ip4_addr_t *gw,
                                       void *state, netif_init_fn init,
                                       netif_input_fn input)
{
    if (fail_next_add) {
        fail_next_add = false;
        return NULL;
    }
    return netif_add(n, ip, mask, gw, state, init, input);
}

#define netif_add inject_netif_add
#include "../src/common/lwip_bridge.c"
#undef netif_add
