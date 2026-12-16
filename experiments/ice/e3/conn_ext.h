// RFC-0008 / 0.4.0 E3 Prototype: External-I/O Connection Backend for libjuice 1.7.6.
// Zero internal threads, zero internal sockets/pipes, zero getifaddrs() calls.
// All packet egress, local candidate addresses, inbound packets, and timer ticks
// are owned by the host event loop / Endpoint Reactor.
#ifndef JUICE_CONN_EXT_H
#define JUICE_CONN_EXT_H

#include "conn.h"

int conn_ext_init(juice_agent_t *agent, conn_registry_t *registry, udp_socket_config_t *config);
void conn_ext_cleanup(juice_agent_t *agent);
void conn_ext_lock(juice_agent_t *agent);
void conn_ext_unlock(juice_agent_t *agent);
int conn_ext_interrupt(juice_agent_t *agent);
int conn_ext_send(juice_agent_t *agent, const addr_record_t *dst, const char *data, size_t size,
                  int ds);
int conn_ext_get_addrs(juice_agent_t *agent, addr_record_t *records, size_t size);

int conn_ext_set_callbacks(juice_agent_t *agent, const juice_ext_callbacks_t *callbacks);
int conn_ext_recv_packet(juice_agent_t *agent, const char *data, size_t size,
                         const void *src_sockaddr, size_t src_sockaddr_len);
int conn_ext_poll_timers(juice_agent_t *agent, int64_t *next_delay_ms);

#endif
