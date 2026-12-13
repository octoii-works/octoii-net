// Loopback-only fixture: the same IPv4 address is bound on every agent.
// Check the selected transport addresses, not just the requested mode.
#ifndef OCTOII_TEST_SELECTED_H
#define OCTOII_TEST_SELECTED_H
#include <juice/juice.h>
#include <stdio.h>
#include <string.h>

static int checkSelected(juice_agent_t *const *agents, int count, int mux) {
    char local[64][JUICE_MAX_ADDRESS_STRING_LEN];
    char remote[64][JUICE_MAX_ADDRESS_STRING_LEN];
    if (count < 1 || count > 64) return 1;
    for (int i = 0; i < count; i++) {
        if (juice_get_selected_addresses(agents[i], local[i], sizeof local[i],
                                         remote[i], sizeof remote[i])) return 1;
        for (int j = 0; j < i; j++) {
            if ((!strcmp(local[i], local[j])) != mux || !strcmp(remote[i], remote[j])) {
                fprintf(stderr, "unexpected ICE pairs: %s -> %s and %s -> %s\n",
                        local[j], remote[j], local[i], remote[i]);
                return 1;
            }
        }
    }
    fprintf(stderr, "%s: %d selected local UDP addresses for %d distinct remotes\n",
            mux ? "MUX" : "POLL", mux ? 1 : count, count);
    return 0;
}
#endif
