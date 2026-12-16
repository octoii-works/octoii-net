// RFC-0008 / 0.4.0 E3 Prototype: External-I/O Connection Backend for libjuice 1.7.6.
// Routes 100% of UDP egress, local address discovery, inbound packets, and timer
// deadlines through host-supplied callbacks with zero libjuice threads or sockets.
#include "conn_ext.h"
#include "agent.h"
#include "log.h"

#include <stdlib.h>
#include <string.h>

typedef struct conn_ext_impl {
	mutex_t mutex;
	juice_ext_callbacks_t cb;
	timestamp_t next_timestamp;
	bool finished;
} conn_ext_impl_t;

int conn_ext_set_callbacks(juice_agent_t *agent, const juice_ext_callbacks_t *callbacks) {
	if (!agent || !callbacks || !callbacks->cb_send || !callbacks->cb_get_addrs)
		return JUICE_ERR_INVALID;
	if (agent->config.concurrency_mode != JUICE_CONCURRENCY_MODE_EXTERNAL)
		return JUICE_ERR_INVALID;
	if (agent->conn_impl)
		return JUICE_ERR_INVALID; // Must be configured before juice_gather_candidates()

	agent->ext_callbacks = *callbacks;
	agent->has_ext_callbacks = true;
	return JUICE_ERR_SUCCESS;
}

int conn_ext_init(juice_agent_t *agent, conn_registry_t *registry, udp_socket_config_t *config) {
	(void)registry;
	(void)config;
	if (!agent->has_ext_callbacks) {
		JLOG_ERROR("External I/O mode requires juice_ext_set_callbacks() before gathering");
		return -1;
	}

	conn_ext_impl_t *impl = (conn_ext_impl_t *)calloc(1, sizeof(*impl));
	if (!impl)
		return -1;

	mutex_init(&impl->mutex, MUTEX_RECURSIVE);
	impl->cb = agent->ext_callbacks;
	impl->next_timestamp = 0;
	impl->finished = false;

	agent->conn_impl = impl;
	return 0;
}

void conn_ext_cleanup(juice_agent_t *agent) {
	conn_ext_impl_t *impl = (conn_ext_impl_t *)agent->conn_impl;
	if (impl) {
		agent->conn_impl = NULL;
		mutex_destroy(&impl->mutex);
		free(impl);
	}
}

void conn_ext_lock(juice_agent_t *agent) {
	conn_ext_impl_t *impl = (conn_ext_impl_t *)agent->conn_impl;
	if (impl)
		mutex_lock(&impl->mutex);
}

void conn_ext_unlock(juice_agent_t *agent) {
	conn_ext_impl_t *impl = (conn_ext_impl_t *)agent->conn_impl;
	if (impl)
		mutex_unlock(&impl->mutex);
}

int conn_ext_interrupt(juice_agent_t *agent) {
	conn_ext_impl_t *impl = (conn_ext_impl_t *)agent->conn_impl;
	if (!impl)
		return -1;
	if (impl->cb.cb_wake)
		impl->cb.cb_wake(agent, impl->cb.user_ptr);
	return 0;
}

int conn_ext_send(juice_agent_t *agent, const addr_record_t *dst, const char *data, size_t size,
                  int ds) {
	conn_ext_impl_t *impl = (conn_ext_impl_t *)agent->conn_impl;
	if (!impl || !impl->cb.cb_send || !dst)
		return -1;
	return impl->cb.cb_send(agent, &dst->addr, (size_t)dst->len, data, size, ds, impl->cb.user_ptr);
}

int conn_ext_get_addrs(juice_agent_t *agent, addr_record_t *records, size_t size) {
	conn_ext_impl_t *impl = (conn_ext_impl_t *)agent->conn_impl;
	if (!impl || !impl->cb.cb_get_addrs || !records || size == 0)
		return -1;

	struct sockaddr_storage *tmp = (struct sockaddr_storage *)calloc(size, sizeof(*tmp));
	if (!tmp)
		return -1;

	int count = impl->cb.cb_get_addrs(agent, tmp, sizeof(*tmp), size, impl->cb.user_ptr);
	if (count < 0) {
		free(tmp);
		return -1;
	}
	if ((size_t)count > size)
		count = (int)size;

	for (int i = 0; i < count; ++i) {
		memset(&records[i], 0, sizeof(records[i]));
		records[i].addr = tmp[i];
		records[i].len = addr_get_len((const struct sockaddr *)&records[i].addr);
		records[i].socktype = SOCK_DGRAM;
	}
	free(tmp);
	return count;
}

int conn_ext_recv_packet(juice_agent_t *agent, const char *data, size_t size,
                         const void *src_sockaddr, size_t src_sockaddr_len) {
	if (!agent || !agent->conn_impl || !data || !src_sockaddr ||
	    src_sockaddr_len == 0 || src_sockaddr_len > sizeof(struct sockaddr_storage))
		return JUICE_ERR_INVALID;
	if (agent->config.concurrency_mode != JUICE_CONCURRENCY_MODE_EXTERNAL)
		return JUICE_ERR_INVALID;

	conn_ext_impl_t *impl = (conn_ext_impl_t *)agent->conn_impl;
	if (impl->finished)
		return JUICE_ERR_FAILED;

	addr_record_t src;
	memset(&src, 0, sizeof(src));
	memcpy(&src.addr, src_sockaddr, src_sockaddr_len);
	src.len = (socklen_t)src_sockaddr_len;
	src.socktype = SOCK_DGRAM;
	addr_unmap_inet6_v4mapped((struct sockaddr *)&src.addr, &src.len);

	// libjuice's agent_conn_recv expects a mutable buffer (for STUN fingerprint/integrity checks).
	char stack_buf[4096];
	if (size > sizeof(stack_buf))
		return JUICE_ERR_TOO_LARGE;
	memcpy(stack_buf, data, size);

	if (agent_conn_recv(agent, stack_buf, size, &src) != 0) {
		impl->finished = true;
		return JUICE_ERR_FAILED;
	}
	if (agent_conn_update(agent, &impl->next_timestamp) != 0) {
		impl->finished = true;
		return JUICE_ERR_FAILED;
	}
	return JUICE_ERR_SUCCESS;
}

int conn_ext_poll_timers(juice_agent_t *agent, int64_t *next_delay_ms) {
	if (!agent || !agent->conn_impl)
		return JUICE_ERR_INVALID;
	if (agent->config.concurrency_mode != JUICE_CONCURRENCY_MODE_EXTERNAL)
		return JUICE_ERR_INVALID;

	conn_ext_impl_t *impl = (conn_ext_impl_t *)agent->conn_impl;
	if (impl->finished) {
		if (next_delay_ms) *next_delay_ms = -1;
		return JUICE_ERR_FAILED;
	}

	if (agent_conn_update(agent, &impl->next_timestamp) != 0) {
		impl->finished = true;
		if (next_delay_ms) *next_delay_ms = -1;
		return JUICE_ERR_FAILED;
	}

	if (next_delay_ms) {
		if (impl->next_timestamp <= 0) {
			*next_delay_ms = -1;
		} else {
			timediff_t diff = impl->next_timestamp - current_timestamp();
			*next_delay_ms = diff > 0 ? (int64_t)diff : 0;
		}
	}
	return JUICE_ERR_SUCCESS;
}
